"""Responses after a confirmed attack.
block    : drop traffic from the dominant source on the hosting node and close its sockets inside the pod
isolate  : NetworkPolicy that admits only the known client networks.  impl v2 (proposed) additionally removes the
           connection-tracking entries and the pod sockets of every source outside the allowlist, because a
           NetworkPolicy filters only flows created after it is applied (keep-alive flows of an HTTP flood survive)
relocate : drain, start the pod on another worker, hand over the hash-chained log, verify (moving target)
rebuild  : the same handover to a fresh pod on the same node"""
import json, os, subprocess, time, collections, threading, ipaddress, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mtd
NODES = ('node-a', 'node-b', 'node-c')
ALLOW = ['172.17.0.1/32', '10.42.0.0/16', '192.0.2.2/32']
def npid(n): return subprocess.run(['docker', 'inspect', '-f', '{{.State.Pid}}', n], capture_output=True, text=True).stdout.strip()
def nsx(n, *a): return subprocess.run(['nsenter', '-t', npid(n), '-n'] + list(a), capture_output=True, text=True)
def flows(node, podip):
    """live tracked flows towards the NodePort or the pod: list of source addresses (original direction)"""
    out = []
    for l in nsx(node, 'conntrack', '-L', '-p', 'tcp').stdout.splitlines():
        if 'TIME_WAIT' in l or 'CLOSE' in l: continue
        f = {}
        for x in l.split():
            if '=' in x:
                k, v = x.split('=', 1)
                if k in ('src', 'dst', 'dport') and k not in f: f[k] = v
        if f.get('dport') == '30080' or f.get('dst') == podip: out.append(f['src'])
    return out
def offender(node, podip):
    c = collections.Counter(s for s in flows(node, podip) if not s.startswith('10.42.')); tot = sum(c.values())
    if not tot: return None, 0, 0
    src, n = c.most_common(1)[0]
    return (src if n >= 50 and n / tot >= 0.5 else None), n, tot
def pod_pid(podip):
    for p in subprocess.run(['pgrep', '-f', 'gunicorn.*shop:app'], capture_output=True, text=True).stdout.split():
        if podip + '/' in subprocess.run(['nsenter', '-t', p, '-n', 'ip', '-4', '-o', 'addr', 'show', 'eth0'], capture_output=True, text=True).stdout: return p
def kill_sockets(podip, src):
    p = pod_pid(podip)
    if not p: return 0
    n = subprocess.run(['nsenter', '-t', p, '-n', 'ss', '-Htn', 'dst', src], capture_output=True, text=True).stdout.count('\n')
    subprocess.run(['nsenter', '-t', p, '-n', 'ss', '-K', '-tn', 'dst', src], capture_output=True); return n
def block(node, podip):
    t0 = time.time(); src, n, tot = offender(node, podip); killed = 0
    if src:
        nsx(node, 'iptables', '-I', 'FORWARD', '1', '-s', src, '-m', 'comment', '--comment', 'ebd-block', '-j', 'DROP'); nsx(node, 'conntrack', '-D', '-s', src)
        killed = kill_sockets(podip, src)
    return dict(action='block', src=src, n=n, tot=tot, killed=killed, ok=src is not None, t=time.time() - t0)
def unblock_all():
    for n in NODES:
        for r in nsx(n, 'iptables', '-S', 'FORWARD').stdout.splitlines():
            if 'ebd-block' in r: nsx(n, 'iptables', *r.replace('-A ', '-D ', 1).split())
def allowed(src): return any(ipaddress.ip_address(src) in ipaddress.ip_network(c) for c in ALLOW)
def isolate(impl='v2', node=None, podip=None):
    t0 = time.time()
    np_ = dict(apiVersion='networking.k8s.io/v1', kind='NetworkPolicy', metadata=dict(name='shop-isolate'), spec=dict(podSelector=dict(matchLabels=dict(app='shop')), policyTypes=['Ingress'],
               ingress=[{'from': [{'ipBlock': {'cidr': c}} for c in ALLOW]}]))
    subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'apply', '-f', '-'], input=json.dumps(np_), text=True, capture_output=True); purged = 0; killed = 0
    if impl == 'v2' and node and podip:
        bad = sorted({s for s in flows(node, podip) if not allowed(s)})
        if len(bad) > 64: nsx(node, 'conntrack', '-D', '-p', 'tcp', '--orig-port-dst', '30080'); purged = len(bad)      # spoofed flood: purge by port
        else:
            for s in bad: nsx(node, 'conntrack', '-D', '-s', s); killed += kill_sockets(podip, s); purged += 1
    return dict(action='isolate', impl=impl, ok=True, purged=purged, killed=killed, t=time.time() - t0)
def unisolate():
    r = subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'delete', 'networkpolicy', 'shop-isolate', '--ignore-not-found'], capture_output=True, text=True)
    if 'deleted' in r.stdout: time.sleep(8)
def relocate(host, hist, rnd, log):
    t0 = time.time(); T = mtd.migrate(host, hist, rnd, log); threading.Timer(20, mtd.uncordon, args=(host,)).start()
    return dict(action='relocate', ok=T['ok'], target=T['target'], t=time.time() - t0, T=T)
def rebuild(host, rnd, log):
    t0 = time.time(); T = mtd.migrate(host, [host], rnd, log, inplace=True); return dict(action='rebuild', ok=T['ok'], target=T['target'], t=time.time() - t0, T=T)
POLICY_V1 = {'A1_synflood': 'relocate', 'A6_syncrowd': 'relocate', 'A2_httpflood': 'block', 'A3_slowconn': 'block', 'A4_portscan': 'block', 'A5_miner': 'rebuild', 'unknown': 'block'}
def policy_v2():
    for f in (os.path.join(os.environ.get('EBD_DATA', '/work9/data'), 'policy_v2.json'), os.path.join(os.path.dirname(os.path.abspath(__file__)), 'policy_v2.json')):
        if os.path.exists(f): return json.load(open(f))['policy']
    raise FileNotFoundError('derive the policy first (response/derive_policy.py)')
