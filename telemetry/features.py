import json, numpy as np
VOL = ['rx_pps', 'rx_Bps', 'tx_pps', 'tx_Bps', 'cpu']
KER = ['acc_ps', 'ck_ps', 'rst_ps', 'synrecv', 'estab', 'compl', 'rx_bpp', 'nproc']
ALL = VOL + KER
def load(path='/work9/data/tel.jsonl', node='node-a'):
    L = [json.loads(l) for l in open(path) if f'"{node}"' in l]; L.sort(key=lambda r: r['ts']); return L
def rates(L):
    out = []
    for a, b in zip(L, L[1:]):
        dt = b['ts'] - a['ts']
        if b['pid'] != a['pid'] or dt <= 0 or dt > 1.6 or b['rxp'] < a['rxp']: continue
        d = lambda k: max(0.0, (b[k] - a[k]) / dt)
        out.append(dict(ts=b['ts'], rx_pps=d('rxp'), rx_Bps=d('rxb'), tx_pps=d('txp'), tx_Bps=d('txb'), cpu=d('cpu'), acc_ps=d('passive'), ck_ps=d('ck_sent'), rst_ps=d('outrst'),
                        synrecv=b['synrecv'], estab=b['estab'], nproc=b['nproc']))
    return out
def windows(R, w=2):
    W = []
    for i in range(w - 1, len(R)):
        g = R[i - w + 1:i + 1]
        if g[-1]['ts'] - g[0]['ts'] > w + 0.6: continue
        m = {k: float(np.mean([x[k] for x in g])) for k in g[0] if k != 'ts'}
        m['ts'] = g[-1]['ts']; m['t0'] = g[0]['ts'] - 1
        m['rx_bpp'] = m['rx_Bps'] / m['rx_pps'] if m['rx_pps'] > 0.5 else 0.0
        m['compl'] = m['acc_ps'] / max(m['rx_pps'], 1.0); m['nproc'] = max(x['nproc'] for x in g)
        W.append(m)
    return W
def X(W, cols=ALL):
    a = np.array([[w[c] for c in cols] for w in W], float)
    lg = [c not in ('compl', 'cpu', 'nproc') for c in cols]
    a[:, lg] = np.log1p(a[:, lg]); a[:, [c == 'cpu' for c in cols]] *= 100
    return a
def label(W, S):
    out = []
    for w in W:
        s = next((s for s in S if s['t0'] <= w['t0'] and w['ts'] <= s['t1']), None)
        if s is None: continue
        if s['kind'] != 'attack': out.append((w, s, 0)); continue
        a = s['a0'] <= w['t0'] and w['ts'] <= s['a1']; b = w['ts'] < s['a0'] or w['t0'] > s['a1'] + 3
        out.append((w, s, 1 if a else (0 if b else -1)))
    return out
