"""Response matrix: each response applied to each attack family, 20 s after the attack starts; clients use the ClusterIP.
impl v1 = previous design (shared handover port, NetworkPolicy-only isolation); impl v2 = proposed design.
Usage: matrix.py IMPL REPS [FAMILIES] [RESPONSES]; finished cells are skipped, so an interrupted run can be resumed."""
import json, os, subprocess, sys, threading, time, random
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, '..', 'workload'))
import mtd, actions as A
from cluster import fresh, cip, flush
from client import run
import sessions as S
OUT = os.environ.get('EBD_DATA', '/work9/data'); ATT_S, RESP_AT, PRE = 60, 20, 15
def done():
    try: return {json.loads(l)['tag'] for l in open(f'{OUT}/matrix.jsonl')}
    except FileNotFoundError: return set()
def one(impl, att, response, rep):
    A.unisolate(); A.unblock_all(); fresh('node-a', 'Local', 1, 'shared' if impl == 'v1' else 'separate'); ip = cip(); flush(); time.sleep(3)
    tag = f'{impl}_{att}_{response}_{rep}'; t0 = time.time(); rnd = random.Random(rep); S.V = '172.17.0.2'
    th = threading.Thread(target=run, args=(ip, 80, 20, PRE + ATT_S + 15, dict(item=0.75, order=0.25), f'{OUT}/client_m_{tag}.jsonl', rep, 3.0), daemon=True); th.start()
    time.sleep(PRE); t_a = time.time(); pr = S.ATT[att](ATT_S, 500 + rep)
    time.sleep(RESP_AT); t_r = time.time(); podip = S.podip(); out = dict(action='none', ok=True, t=0)
    try:
        if response == 'block': out = A.block('node-a', podip)
        elif response == 'isolate': out = A.isolate(impl, 'node-a', podip)
        elif response == 'relocate': out = A.relocate('node-a', ['node-a'], rnd, open(f'{OUT}/matrix_migrations.jsonl', 'a'))
        elif response == 'rebuild': out = A.rebuild('node-a', rnd, open(f'{OUT}/matrix_migrations.jsonl', 'a'))
    except Exception as e:
        out = dict(action=response, ok=False, err=repr(e)[:300])
        for n in A.NODES: mtd.uncordon(n)
    t_done = time.time()
    while time.time() < t_a + ATT_S and any(p.poll() is None for p in pr): time.sleep(0.5)
    for p in pr: S.stop(p)
    nproc_end = None
    if att == 'A5_miner':
        nproc_end = subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'exec', 'deploy/shop', '--', 'sh', '-c', 'ls -d /proc/[0-9]* | wc -l'], capture_output=True, text=True).stdout.strip()
        subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'exec', 'deploy/shop', '--', 'pkill', '-f', 'hashlib'], capture_output=True)
    th.join(30); out.pop('T', None)
    E = dict(tag=tag, impl=impl, att=att, response=response, rep=rep, t0=t0, t_attack=t_a, t_resp=t_r, t_done=t_done, t_end=t_a + ATT_S, out=out, nproc_end=nproc_end)
    open(f'{OUT}/matrix.jsonl', 'a').write(json.dumps(E, default=str) + '\n'); print(tag, out.get('ok'), out.get('src', out.get('target', '')), out.get('err', ''), flush=True)
if __name__ == '__main__':
    impl = sys.argv[1]; reps = [int(r) for r in sys.argv[2].split(',')]
    fams = sys.argv[3].split(',') if len(sys.argv) > 3 and sys.argv[3] else list(S.ATT)
    rs = sys.argv[4].split(',') if len(sys.argv) > 4 and sys.argv[4] else ['none', 'block', 'isolate', 'relocate', 'rebuild']
    D = done()
    for rep in reps:
        for a in fams:
            for r in rs:
                if f'{impl}_{a}_{r}_{rep}' in D: continue
                try: one(impl, a, r, rep)
                except Exception as e: print('FAILED', a, r, repr(e), flush=True)
    A.unisolate(); A.unblock_all()
