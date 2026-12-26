"""Labelled sessions for the unified study; the attacker uses network namespace 'atk' (172.17.0.50), benign clients the host address."""
import json, subprocess, sys, threading, time, random
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from client import run
V = '172.17.0.2'; P = 30080; OUT = os.environ.get('EBD_DATA', '/work9/data'); HERE = os.path.dirname(os.path.abspath(__file__))
MIX = dict(item=0.7, order=0.25, big=0.05)
def sh(*a, ns=False, **k): return subprocess.Popen((['ip', 'netns', 'exec', 'atk'] if ns else []) + list(a), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, **k)
def stop(p):
    import os, signal
    try: os.killpg(p.pid, signal.SIGTERM)
    except Exception: pass
def flush():
    for n in ('node-a', 'node-b', 'node-c'):
        pid = subprocess.run(['docker', 'inspect', '-f', '{{.State.Pid}}', n], capture_output=True, text=True).stdout.strip()
        subprocess.run(['nsenter', '-t', pid, '-n', 'conntrack', '-F'], capture_output=True)
def podip():
    r = json.loads(subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'get', 'pods', '-l', 'app=shop', '-o', 'json'], capture_output=True, text=True).stdout)
    return [p['status']['podIP'] for p in r['items'] if not p['metadata'].get('deletionTimestamp')][0]
def bg(rate, dur, seed, log, mix=MIX):
    t = threading.Thread(target=run, args=(V, P, rate, dur, mix, log, seed), daemon=True); t.start(); return t
# attack launchers: (duration, seed) -> list of processes
ATT = {
 'A1_synflood':  lambda d, s: [sh(HERE + '/synf', V, str(P), '3000', str(d), '10', '64', '0', '0', '0', str(s))],
 'A2_httpflood': lambda d, s: [sh('ab', '-q', '-k', '-c', '60', '-t', str(d), '-n', '100000000', '-s', '3', f'http://{V}:{P}/search?q=flood', ns=True)],
 'A3_slowconn':  lambda d, s: [sh('python3', HERE + '/slowloris.py', V, str(P), '300', str(d), ns=True)],
 'A4_portscan':  lambda d, s: [sh('sh', '-c', f'end=$(($(date +%s)+{int(d)})); while [ $(date +%s) -lt $end ]; do nmap -sS -Pn -n -p- --min-rate 3000 --max-retries 0 -T4 {podip()} >/dev/null 2>&1; done', ns=True)],
 'A5_miner':     lambda d, s: [sh('k3s', 'kubectl', '-n', 'mig', 'exec', 'deploy/shop', '--', 'python3', '-c', f"import time,hashlib\nt=time.time();h=b''\nwhile time.time()-t<{d}: h=hashlib.sha256(h).digest()")],
 'A6_syncrowd':  lambda d, s: [sh(HERE + '/synf', V, str(P), '2000', str(d), '64', '4096', '0', '60', '0', str(s)), sh('ab', '-q', '-c', '40', '-t', str(d), '-n', '10000000', '-s', '3', f'http://{V}:{P}/item')],
}
BEN = {
 'B1_idle': dict(), 'B2_steady20': dict(rate=20), 'B3_steady80': dict(rate=80),
 'B4_flash': dict(rate=20, extra=lambda d: [sh('ab', '-q', '-c', '40', '-t', str(d), '-n', '10000000', '-s', '3', f'http://{V}:{P}/item')]),
 'B5_download': dict(rate=15, mix=dict(big=1.0)), 'B6_ramp': dict(rate='ramp'),
 'B7_reports': dict(rate=20, extra=lambda d: [sh('sh', '-c', f'for i in $(seq {int(d / 5)}); do curl -s -m10 http://{V}:{P}/report >/dev/null; sleep 4; done')]),
 'B8_apiclient': dict(rate=10, extra=lambda d: [sh('ab', '-q', '-k', '-c', '4', '-t', str(d), '-n', '100000000', '-s', '3', f'http://{V}:{P}/search?q=api')]),
}
def session(name, rep, seed, dur=60, a0=20, a1=50):
    flush(); time.sleep(3); t0 = time.time(); clog = f'{OUT}/client_{name}_{rep}.jsonl'
    b = BEN.get(name, dict(rate=20)); rate = b.get('rate', 0)
    if rate == 'ramp': rate = lambda t: 10 + 140 * t / dur
    th = bg(rate, dur, seed, clog, b.get('mix', MIX)) if rate else None
    time.sleep(a0); ev = dict(name=name, rep=rep, seed=seed, t0=t0, t1=t0 + dur, kind='attack' if name in ATT else 'benign')
    pr = ATT[name](a1 - a0, seed) if name in ATT else (b['extra'](a1 - a0) if 'extra' in b else [])
    ev['a0'] = time.time()
    while time.time() < ev['a0'] + (a1 - a0) + 1 and any(p.poll() is None for p in pr): time.sleep(0.2)
    for p in pr:
        if p.poll() is None: p.terminate()
    if name == 'A5_miner': subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'exec', 'deploy/shop', '--', 'pkill', '-f', 'hashlib'], capture_output=True)
    ev['a1'] = min(time.time(), ev['a0'] + (a1 - a0)); time.sleep(max(0, t0 + dur - time.time()))
    if th: th.join(5)
    open(f'{OUT}/sessions.jsonl', 'a').write(json.dumps(ev) + '\n'); print(name, rep, flush=True)
def marathon(minutes, seed):
    rnd = random.Random(seed); flush(); t0 = time.time(); segs = []
    while time.time() - t0 < minutes * 60:
        k = rnd.choice(list(BEN)); d = rnd.choice([30, 45, 60]); b = BEN[k]; ts = time.time(); rate = b.get('rate', 0)
        if rate == 'ramp': rate = lambda t, d=d: 10 + 140 * t / d
        th = bg(rate, d, rnd.randint(0, 10 ** 6), f'{OUT}/client_marathon.jsonl', b.get('mix', MIX)) if rate else None
        if 'extra' in b:
            time.sleep(d / 3); pr = b['extra'](d / 3)
            for p in pr: p.wait()
        time.sleep(max(0, ts + d - time.time()))
        if th: th.join(5)
        segs.append((k, ts, time.time()))
    open(f'{OUT}/sessions.jsonl', 'a').write(json.dumps(dict(name='marathon', kind='benign', t0=t0, t1=time.time(), segs=segs)) + '\n')
if __name__ == '__main__':
    if sys.argv[1] == 'marathon': marathon(float(sys.argv[2]), int(sys.argv[3]))
    elif sys.argv[1] == 'one': session(sys.argv[2], 0, 1, dur=float(sys.argv[3]), a0=5, a1=float(sys.argv[3]) - 5)
    else:
        for rep in map(int, sys.argv[2].split(',')):
            names = list(BEN) + list(ATT); random.Random(rep).shuffle(names)
            for n in names: session(n, rep, 1000 * rep + names.index(n))
