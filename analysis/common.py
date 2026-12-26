"""Shared measurement helpers: client success and refused writes in a time window, attack residue from the node telemetry."""
import json, os, collections, numpy as np
D = os.environ.get('EBD_DATA', '/work9/data')
_TEL = None
def jl(path):
    try: return [json.loads(l) for l in open(path) if l.strip()]
    except FileNotFoundError: return []
def client(path, t0, t1):
    L = [r for r in jl(path) if t0 <= r['t'] < t1]; n = len(L)
    ok = sum(r['st'] == 200 for r in L); w = [r for r in L if r['op'] == 'order']
    return dict(n=n, served=ok / n if n else None, writes=len(w), refused=sum(r['st'] == 503 for r in w), failed=n - ok)
def tel():
    global _TEL
    if _TEL is None:
        by = collections.defaultdict(list)
        for l in open(f'{D}/tel.jsonl'):
            try: r = json.loads(l)
            except ValueError: continue
            by[r['node']].append(r)
        _TEL = {k: sorted(v, key=lambda r: r['ts']) for k, v in by.items()}
    return _TEL
def residue(t0, t1):
    """per-second SYN cookies and resets sent, CPU cores and process count of the service pod(s), summed over nodes"""
    ck = rst = cpu = 0.0; npr = 0; T = tel()
    for node, L in T.items():
        ts = np.array([r['ts'] for r in L]); i0, i1 = np.searchsorted(ts, t0), np.searchsorted(ts, t1)
        seg = L[max(i0 - 1, 0):i1]
        seg = [r for r in seg]
        if len(seg) < 2: continue
        # split on pod restarts (pid changes) and accumulate rates over each continuous piece
        dur = 0.0; c = dict(ck=0.0, rst=0.0, cpu=0.0)
        for a, b in zip(seg, seg[1:]):
            dt = b['ts'] - a['ts']
            if b['pid'] != a['pid'] or dt <= 0 or dt > 3: continue
            dur += dt; c['ck'] += max(0, b['ck_sent'] - a['ck_sent']); c['rst'] += max(0, b['outrst'] - a['outrst']); c['cpu'] += max(0, b['cpu'] - a['cpu'])
        if dur > 0:
            span = t1 - t0; ck += c['ck'] / span; rst += c['rst'] / span; cpu += c['cpu'] / span
            npr = max(npr, max(r['nproc'] for r in seg if t0 <= r['ts'] <= t1) if any(t0 <= r['ts'] <= t1 for r in seg) else 0)
    return dict(ck=ck, rst=rst, cpu=cpu, nproc=npr)
