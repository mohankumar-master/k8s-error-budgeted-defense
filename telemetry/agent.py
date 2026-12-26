"""Node agent v2: per pod, once per second: network-namespace counters, socket states, and CPU and process count of the whole pod PID namespace."""
import os, time, json, sys
HZ = os.sysconf('SC_CLK_TCK')
def ns(p, k):
    try: return os.readlink(f'/proc/{p}/ns/{k}')
    except Exception: return None
def find():
    """map node -> (anchor pid, pid-namespace id)"""
    out = {}
    for p in os.listdir('/proc'):
        if not p.isdigit(): continue
        try:
            cmd = open(f'/proc/{p}/cmdline', 'rb').read()
            if b'gunicorn' not in cmd or b'shop:app' not in cmd: continue
            env = dict(x.split(b'=', 1) for x in open(f'/proc/{p}/environ', 'rb').read().split(b'\0') if b'=' in x)
            node = env.get(b'NODE', b'').decode()
            if node and node not in out: out[node] = (int(p), ns(p, 'pid'))
        except Exception: pass
    return out
def members(pidns):
    return [int(p) for p in os.listdir('/proc') if p.isdigit() and ns(p, 'pid') == pidns]
def kv(path, sect):
    L = [l.split() for l in open(path) if l.startswith(sect)]; o = {}
    for i in range(0, len(L), 2): o.update(dict(zip(L[i][1:], map(int, L[i + 1][1:]))))
    return o
def cpu(pids):
    c = 0
    for p in pids:
        try: st = open(f'/proc/{p}/stat').read().rsplit(')', 1)[1].split(); c += int(st[11]) + int(st[12])
        except Exception: pass
    return c / HZ
def sample(pid, pids):
    dev = {l.split(':')[0].strip(): list(map(int, l.split(':')[1].split())) for l in open(f'/proc/{pid}/net/dev').readlines()[2:]}
    e = dev.get('eth0', [0] * 16); snmp = kv(f'/proc/{pid}/net/snmp', 'Tcp:'); ext = kv(f'/proc/{pid}/net/netstat', 'TcpExt:')
    syn = est = 0
    for l in open(f'/proc/{pid}/net/tcp').readlines()[1:]:
        f = l.split()
        if f[1].endswith(':1F90'):
            if f[3] == '03': syn += 1
            elif f[3] == '01': est += 1
    return dict(rxb=e[0], rxp=e[1], txb=e[8], txp=e[9], passive=snmp['PassiveOpens'], fails=snmp['AttemptFails'], outrst=snmp['OutRsts'], inerr=snmp['InErrs'],
                ck_sent=ext.get('SyncookiesSent', 0), ovf=ext.get('ListenOverflows', 0), synrecv=syn, estab=est, cpu=cpu(pids), nproc=len(pids))
out = open(sys.argv[1], 'a', buffering=1); cache = {}; mem = {}; last = 0
while True:
    ts = time.time()
    if ts - last > 3 or any(not os.path.exists(f'/proc/{v[0]}') for v in cache.values()):
        cache = find(); mem = {n: members(v[1]) for n, v in cache.items()}; last = ts
    for node, (pid, pns) in cache.items():
        try:
            s = sample(pid, mem[node]); s.update(ts=round(ts, 3), node=node, pid=pid); out.write(json.dumps(s) + '\n')
        except Exception: pass
    time.sleep(max(0, 1 - (time.time() - ts)))
