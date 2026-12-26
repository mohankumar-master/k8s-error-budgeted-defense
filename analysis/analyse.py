"""Summaries of all experiments -> results/summary.json (input of the figures and of the tables in the article)."""
import json, os, sys, collections, statistics, numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, '..', 'response'))
from common import D, jl, client, residue
from scipy.stats import beta as B
OUTD = os.path.join(HERE, '..', 'results'); FAM = ['A1_synflood', 'A2_httpflood', 'A3_slowconn', 'A4_portscan', 'A5_miner', 'A6_syncrowd']
def cp(k, n):
    """Clopper-Pearson 95% interval"""
    return (0.0 if k == 0 else float(B.ppf(0.025, k, n - k + 1)), 1.0 if k == n else float(B.ppf(0.975, k + 1, n - k)))
def admission():
    R = {}
    for mode in ('v1', 'v2'):
        L = jl(f'{D}/admission_{mode}.jsonl'); dec = jl(f'{D}/admission_decisions_{mode}.jsonl')
        if not L: continue
        integ = lambda r: 'integrity' in r['msg']; risk = lambda r: 'risk:' in r['msg']
        by = collections.defaultdict(list)
        for r in L: by[r['alteration']].append(r)
        det = {a: dict(n=len(v) // 3, refused_integrity=sum(integ(r) for r in v if r['spec'] == 'hardened')) for a, v in by.items()}
        clean = by['clean']; k = sum(integ(r) for r in clean); n = len(clean)
        spec = {s: dict(n=sum(r['spec'] == s for r in clean), refused_risk=sum(risk(r) and not integ(r) for r in clean if r['spec'] == s), admitted=sum(r['allowed'] for r in clean if r['spec'] == s)) for s in ('hardened', 'default', 'hostpath')}
        lat_first = [d['decide_s'] for d in dec if not d['detail'][0]['cached']]; lat_cached = [d['decide_s'] for d in dec if d['detail'][0]['cached']]
        cov = [d['detail'][0]['ref_cov'] / max(d['detail'][0]['ref_tot'], 1) for d in dec if not d['detail'][0]['cached'] and d['detail'][0].get('ref_tot')]
        altered = [r for a, v in by.items() if a != 'clean' for r in v if r['spec'] == 'hardened']
        R[mode] = dict(n_requests=len(L), detection=det, clean_false_integrity=dict(k=k, n=n, ci=cp(k, n)), spec=spec, altered_detected=sum(integ(r) for r in altered), altered_n=len(altered),
                       latency_first_s=dict(median=statistics.median(lat_first), p95=float(np.percentile(lat_first, 95))) if lat_first else None,
                       latency_cached_ms=dict(median=1000 * statistics.median(lat_cached), p95=1000 * float(np.percentile(lat_cached, 95))) if lat_cached else None,
                       api_latency_s=dict(median=statistics.median(r['latency'] for r in L)), ref_coverage=float(np.mean(cov)) if cov else None)
    return R
def matrix():
    out = {}
    for E in jl(f'{D}/matrix.jsonl'):
        t0, t1 = E['t_done'] + 5, E['t_end']; c = client(f"{D}/client_m_{E['tag']}.jsonl", t0, t1); r = residue(t0, t1)
        c['refused'] = client(f"{D}/client_m_{E['tag']}.jsonl", E['t_resp'], t1)['refused']          # writes refused from the response on
        out.setdefault(E['impl'], collections.defaultdict(list))[E['att'] + '|' + E['response']].append(dict(served=c['served'], refused=c['refused'], ok=E['out'].get('ok'), err=E['out'].get('err'), **r))
    S = {}
    for impl, C in out.items():
        S[impl] = {}
        for k, L in C.items():
            S[impl][k] = dict(n=len(L), ok=sum(bool(x['ok']) for x in L), **{m: float(np.mean([x[m] for x in L if x[m] is not None])) if any(x[m] is not None for x in L) else None for m in ('served', 'refused', 'ck', 'rst', 'cpu')},
                              served_sd=float(np.std([x['served'] for x in L if x['served'] is not None])) if len(L) > 1 else 0.0)
    return S
def e2e():
    R = {}
    for f in sorted(os.listdir(D)):
        if not (f.startswith('e2e_') and f.endswith('.jsonl')) or len(f[:-6].split('_')) != 3: continue
        tag = f[:-6]; policy, seed = tag.split('_')[1], tag.split('_')[2]; ev = jl(f'{D}/{f}'); cl = f'{D}/client_{tag}.jsonl'
        fin = json.load(open(f'{D}/{tag}_final.json')) if os.path.exists(f'{D}/{tag}_final.json') else {}
        during = [client(cl, e['t_attack'], e['t_end']) for e in ev]; between = [client(cl, e['t_end'], ev[i + 1]['t_attack']) for i, e in enumerate(ev[:-1])]
        resp = [r for e in ev for r in e['responses']]; conf = [e for e in ev if e['responses']]
        per = collections.defaultdict(list)
        for e, c in zip(ev, during): per[e['att']].append(dict(served=c['served'], action=e['responses'][0]['action'] if e['responses'] else None, label=e['responses'][0]['label'] if e['responses'] else None))
        tot = lambda L, k: sum(x[k] for x in L)
        R[tag] = dict(policy=policy, seed=int(seed), attacks=len(ev), confirmed=len(conf), delay_median=statistics.median([e['responses'][0]['t_conf'] - e['t_attack'] for e in conf]) if conf else None,
                      delays=[round(e['responses'][0]['t_conf'] - e['t_attack'], 2) for e in conf],
                      served_during=tot(during, 'n') and (tot(during, 'n') - tot(during, 'failed')) / tot(during, 'n'), served_between=tot(between, 'n') and (tot(between, 'n') - tot(between, 'failed')) / tot(between, 'n'),
                      refused=tot(during, 'refused') + tot(between, 'refused'), writes=tot(during, 'writes') + tot(between, 'writes'),
                      relocations=sum(r['action'] == 'relocate' and r['out'].get('ok') is not False for r in resp), rebuilds=sum(r['action'] == 'rebuild' and r['out'].get('ok') is not False for r in resp),
                      blocks=sum(r['action'] == 'block' for r in resp), isolations=sum(r['action'] == 'isolate' or bool(r['out'].get('fallback')) for r in resp), nones=sum(r['action'] == 'none' for r in resp),
                      failed=sum(r['out'].get('ok') is False for r in resp), false_responses=sum(len(e['false_responses']) for e in ev),
                      labels_correct=sum(1 for e in conf if e['responses'][0]['label'] == e['att']), per_family={k: dict(served=float(np.mean([x['served'] for x in v if x['served'] is not None])), actions=[x['action'] for x in v], labels=[x['label'] for x in v]) for k, v in per.items()},
                      acked=fin.get('acked'), lost=fin.get('lost'), verify=fin.get('verify'),
                      handovers=len(jl(f'{D}/{tag}_migrations.jsonl')), handovers_verified=sum(bool(m.get('ok')) for m in jl(f'{D}/{tag}_migrations.jsonl')))
    return R
def main():
    det = json.load(open(f'{D}/detection_eval.json')) if os.path.exists(f'{D}/detection_eval.json') else None
    pol = json.load(open(f'{D}/policy_v2.json')) if os.path.exists(f'{D}/policy_v2.json') else None
    S = dict(admission=admission(), detection=det, matrix=matrix(), policy_v2=pol, e2e=e2e(), jenkins=jl(f'{D}/jenkins_builds.jsonl'))
    os.makedirs(OUTD, exist_ok=True); json.dump(S, open(f'{OUTD}/summary.json', 'w'), indent=1, default=str); print('written', f'{OUTD}/summary.json')
if __name__ == '__main__': main()
