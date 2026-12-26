"""Cluster helpers: fresh deployment of the service on a node, ClusterIP, conntrack flush on the agent nodes."""
import json, subprocess, sys, time, urllib.request, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app'))
from deploy import manifest, configmap
import mtd
NIP = {'node-a': '172.17.0.2', 'node-b': '172.17.0.3', 'node-c': '172.17.0.4'}
def apply(m): subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'apply', '-f', '-'], input=json.dumps(m), text=True, capture_output=True)
def cip(): return json.loads(subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'get', 'svc', 'shop', '-o', 'json'], capture_output=True, text=True).stdout)['spec']['clusterIP']
def fresh(node='node-a', policy='Local', cookies=1, handover='separate'):
    subprocess.run(['k3s', 'kubectl', 'create', 'namespace', 'mig'], capture_output=True)
    subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'delete', 'deployment', 'shop', '--wait=true'], capture_output=True)
    subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'delete', 'networkpolicy', '--all'], capture_output=True)
    for n in NIP: mtd.uncordon(n)
    configmap(); apply(manifest(node, policy, cookies, '0', handover))
    t0 = time.time()
    while not mtd.current() or len(mtd.pods()) != 1:
        if time.time() - t0 > 180: raise RuntimeError('deployment did not become ready')
        time.sleep(0.5)
    ip = cip(); ok = 0
    while ok < 3:
        try: urllib.request.urlopen(f'http://{ip}/health', timeout=2).read(); ok += 1
        except Exception: ok = 0
        time.sleep(0.3)
def flush():
    for n in NIP:
        pid = subprocess.run(['docker', 'inspect', '-f', '{{.State.Pid}}', n], capture_output=True, text=True).stdout.strip()
        subprocess.run(['nsenter', '-t', pid, '-n', 'conntrack', '-F'], capture_output=True)
if __name__ == '__main__':
    fresh(*(sys.argv[1:2] or ['node-a']), handover=(sys.argv[2] if len(sys.argv) > 2 else 'separate')); print('ready', cip())
