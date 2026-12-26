"""End-to-end run: online detection, attribution and response on one sequence of twelve attacks with benign gaps.
POLICY relocate : previous detector, relocation after every confirmation (shared handover port)
POLICY v1       : previous study - conformal GMM+COPOD, 3-of-4 confirmation, RF(0.6), fixed graduated mapping, shared handover
POLICY v2       : proposed - Mondrian/EVT conformal ensemble, CUSUM confirmation, OOB-conformal attribution,
                  cost-aware mapping derived from the measured response matrix, separate handover server, purging isolation"""
import json, os, subprocess, sys, threading, time, random, collections, numpy as np
HERE = os.path.dirname(os.path.abspath(__file__))
for p in ('', '../workload', '../telemetry', '../detection'): sys.path.insert(0, os.path.join(HERE, p))
import mtd, actions as A
from cluster import fresh, cip, flush
from client import run
from features import rates, windows, X
from models import cauchy
from evaluate import load_online, ALPHA, KAPPA
import sessions as S
OUT = os.environ.get('EBD_DATA', '/work9/data'); NIP = {'node-a': '172.17.0.2', 'node-b': '172.17.0.3', 'node-c': '172.17.0.4'}
class Online:
    def __init__(s, model, kind):
        s.m = model; s.kind = kind; s.f = open(f'{OUT}/tel.jsonl'); s.f.seek(0, os.SEEK_END); s.log = []; s.reset(None)
    def reset(s, host): s.host = host; s.buf = []; s.flags = []; s.labels = []; s.S = 0.0; s.armed = False; s.clean = 0
    def poll(s):
        out = []
        for line in s.f.readlines():
            try: r = json.loads(line)
            except ValueError: continue
            if r['node'] != s.host: continue
            s.buf = (s.buf + [r])[-4:]; W = windows(rates(s.buf))
            if not W: continue
            x = X(W[-1:]); p = float(s.m.p(x)[0]); a = int(p <= ALPHA); c = str(s.m.clf.predict(x)[0])
            s.flags = (s.flags + [a])[-4:]; s.labels = (s.labels + [c if a else None])[-4:]
            if s.kind == 'v2': s.S = max(0.0, s.S + (-np.log10(max(p, 1e-12))) - KAPPA)
            s.clean = 0 if a else s.clean + 1
            if not s.armed and s.clean >= 10: s.armed = True; s.S = 0.0
            conf = bool(s.armed and ((sum(s.flags) >= 3) if s.kind == 'v1' else (s.S >= s.m.h)))
            s.log.append((W[-1]['ts'], s.host, p, a, c, conf)); out.append((W[-1]['ts'], conf))
        return out
    def label(s):
        v = [c for c in s.labels if c]
        if s.kind == 'v2': v = [c for c in v if c != 'unknown'] or v          # v2: a known family outweighs 'unknown'
        return collections.Counter(v).most_common(1)[0][0] if v else 'unknown'
def scenario(seed):
    rnd = random.Random(seed); att = list(S.ATT) * 2; rnd.shuffle(att)
    return list(zip(att, [rnd.choice(['steady', 'flash', 'reports', 'api']) for _ in att]))
def gap_load(kind, d):
    if kind == 'flash': return S.BEN['B4_flash']['extra'](d)
    if kind == 'reports': return S.BEN['B7_reports']['extra'](d)
    if kind == 'api': return S.BEN['B8_apiclient']['extra'](d)
    return []
def main(policy, seed=21, att_s=50, gap_s=40):
    impl = 'v2' if policy == 'v2' else 'v1'; P = A.policy_v2() if policy == 'v2' else A.POLICY_V1
    A.unisolate(); A.unblock_all(); [mtd.uncordon(n) for n in A.NODES]
    fresh('node-a', 'Local', 1, 'separate' if impl == 'v2' else 'shared'); ip = cip(); flush(); rnd = random.Random(seed)
    sc = scenario(seed); total = len(sc) * (att_s + gap_s) + 60; tag = f'e2e_{policy}_{seed}'
    acked = []
    th = threading.Thread(target=run, args=(ip, 80, 20, total, dict(item=0.75, order=0.25), f'{OUT}/client_{tag}.jsonl', seed, 3.0, acked), daemon=True); th.start()
    det = Online(load_online()[impl], impl); host = 'node-a'; hist = ['node-a']; det.reset(host); mlog = open(f'{OUT}/{tag}_migrations.jsonl', 'a')
    def act_on(act, lab, ts, record):
        nonlocal host
        t0 = time.time(); pod = S.podip()
        try:
            if act == 'none': o = dict(action='none', ok=True)
            elif act == 'block':
                o = A.block(host, pod)
                if not o['ok']: o['fallback'] = A.isolate(impl, host, pod)
            elif act == 'isolate': o = A.isolate(impl, host, pod)
            elif act == 'relocate': o = A.relocate(host, hist, rnd, mlog); host = o['target']
            else: o = A.rebuild(host, rnd, mlog)
        except Exception as ex:                                  # failed handover: the old pod keeps serving
            o = dict(action=act, ok=False, err=repr(ex)[:200])
            for n in A.NODES: mtd.uncordon(n)
            subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'rollout', 'undo', 'deployment/shop'], capture_output=True)
            time.sleep(5); host = [p['spec']['nodeName'] for p in mtd.pods() if p['status'].get('podIP')][0]
        o.pop('T', None); record.append(dict(t_conf=ts, label=lab, action=act, t_act=t0, t_done=time.time(), out=o)); det.reset(host)
    def watch(until, record):
        pending = None; extra = 0
        while time.time() < until:
            for ts, conf in det.poll():
                if pending is not None: extra += 1
                if conf and pending is None: pending = ts; extra = 0
                if pending is not None:
                    lab = det.label()
                    # v2 defers the attribution by at most two windows while the label is still unknown
                    if policy != 'v2' or lab != 'unknown' or extra >= 2:
                        act = 'relocate' if policy == 'relocate' else P.get(lab, P.get('unknown', 'block'))
                        act_on(act, lab, pending, record); return
            time.sleep(0.2)
    time.sleep(20)
    for k, (att, gap) in enumerate(sc):
        S.V = NIP[host]; t_a = time.time(); pr = S.ATT[att](att_s, 900 + k); rec = []
        while time.time() < t_a + att_s and not rec: watch(min(t_a + att_s, time.time() + 1), rec)
        while time.time() < t_a + att_s and any(p.poll() is None for p in pr): time.sleep(0.3)
        for p in pr: S.stop(p)
        if att == 'A5_miner': subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'exec', 'deploy/shop', '--', 'pkill', '-f', 'hashlib'], capture_output=True)
        t_e = time.time(); A.unisolate(); A.unblock_all(); flush(); det.reset(host)
        g = gap_load(gap, gap_s - 10); grec = []
        while time.time() < t_e + gap_s: watch(t_e + gap_s, grec)
        for p in g: S.stop(p)
        E = dict(k=k, att=att, gap=gap, t_attack=t_a, t_end=t_e, host_after=host, responses=rec, false_responses=grec)
        json.dump(det.log, open(f'{OUT}/{tag}_detlog.json', 'w')); open(f'{OUT}/{tag}.jsonl', 'a').write(json.dumps(E, default=str) + '\n')
        print(k, att, [(r['label'], r['action'], round(r['t_conf'] - t_a, 1), r['out'].get('ok')) for r in rec], 'gap', gap, len(grec), flush=True)
    th.join(60)                                                  # every acknowledged write must be in the final log
    cur = mtd.current(); podip = cur['status']['podIP'] if cur else S.podip(); open(f'{OUT}/{tag}_acked.json', 'w').write(json.dumps(acked)); body = json.loads(subprocess.run(['curl', '-s', '-m', '20', f'http://{podip}:8080/stats'], capture_output=True, text=True).stdout or '{}')
    exp = subprocess.run(['curl', '-s', '-m', '30', f'http://{podip}:9090/export'], capture_output=True, text=True).stdout
    try: hs = {r[5] for r in json.loads(exp)}; lost = sum(1 for h in acked if h not in hs); vr = json.loads(subprocess.run(['curl', '-s', '-m', '20', f'http://{podip}:9090/verify'], capture_output=True, text=True).stdout)
    except Exception as e: hs, lost, vr = set(), None, dict(err=repr(e))
    json.dump(dict(policy=policy, seed=seed, acked=len(acked), final_n=len(hs), lost=lost, verify=vr, stats=body), open(f'{OUT}/{tag}_final.json', 'w')); print('final', len(acked), len(hs), lost, vr)
if __name__ == '__main__':
    if len(sys.argv) < 2 or sys.argv[1] not in ('relocate', 'v1', 'v2'): sys.exit('POLICY must be relocate, v1 or v2')
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] else 21)
