"""Cost-aware response mapping derived from the measured response matrix (proposed policy v2).
For every family, a response is 'effective' when it removes the attack residue at the pod (SYN cookies, resets or
miner CPU at most 10% of the no-response value) or, for the families that act on the clients (HTTP flood, slow
connections), when it keeps at least 90% of the client requests served.  Among effective responses the one with the
highest client success is chosen, and responses within one percentage point are ranked by the number of client
writes refused during a handover, then by the order none < block < isolate < rebuild < relocate."""
import json, os, sys, collections, numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(HERE, '..', 'analysis'))
from common import D, jl, client, residue
ORDER = ['none', 'block', 'isolate', 'rebuild', 'relocate']
RES = {'A1_synflood': 'ck', 'A6_syncrowd': 'ck', 'A4_portscan': 'rst', 'A5_miner': 'cpu'}
def cells(impl='v2'):
    out = collections.defaultdict(list)
    for E in jl(f'{D}/matrix.jsonl'):
        if E['impl'] != impl: continue
        t0, t1 = E['t_done'] + 5, E['t_end']; c = client(f"{D}/client_m_{E['tag']}.jsonl", t0, t1); r = residue(t0, t1)
        c['refused'] = client(f"{D}/client_m_{E['tag']}.jsonl", E['t_resp'], t1)['refused']
        out[E['att'], E['response']].append(dict(served=c['served'], refused=c['refused'], ok=E['out'].get('ok'), **r))
    return out
def summarize(C):
    S = {}
    for (a, r), L in C.items():
        S[a, r] = {k: float(np.mean([x[k] for x in L if x[k] is not None])) if any(x[k] is not None for x in L) else None for k in ('served', 'refused', 'ck', 'rst', 'cpu')}
        S[a, r]['n'] = len(L)
    return S
def derive(S):
    fams = sorted({a for a, _ in S}); pol = {}; why = {}
    for a in fams:
        cand = []
        for r in ORDER:
            if (a, r) not in S: continue
            s = S[a, r]; base = S.get((a, 'none'), s)
            if a in RES:
                k = RES[a]; base_cpu = 0.05 if k == 'cpu' else 0.0
                eff = (s[k] - base_cpu) <= 0.1 * max(base[k] - base_cpu, 1e-9)
            else: eff = (s['served'] or 0) >= 0.90
            cand.append((r, eff, s['served'] or 0, s['refused'] or 0))
        pool = [c for c in cand if c[1]] or cand
        best = max(c[2] for c in pool); near = [c for c in pool if c[2] >= best - 0.01]
        near.sort(key=lambda c: (c[3], ORDER.index(c[0]))); pol[a] = near[0][0]; why[a] = cand
    means = {r: np.mean([S[a, r]['served'] or 0 for a in fams if (a, r) in S]) for r in ORDER if r != 'none'}
    pol['unknown'] = max(means, key=means.get)
    return pol, why
if __name__ == '__main__':
    S = summarize(cells('v2')); pol, why = derive(S)
    json.dump(dict(policy=pol, evidence={a: why[a] for a in why}, matrix={f'{a}|{r}': v for (a, r), v in S.items()}), open(os.path.join(HERE, 'policy_v2.json'), 'w'), indent=1)
    json.dump(dict(policy=pol), open(f'{D}/policy_v2.json', 'w')); print(json.dumps(pol, indent=1))
