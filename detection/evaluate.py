"""Offline evaluation of the previous (v1) and the proposed (v2) detection and attribution on the recorded sessions.
Main split: repetition 1 fits the detectors, repetition 2 calibrates them, repetition 3 is the test set; the continuous
benign run is used only to measure false alarms. The two other rotations of the repetitions give the spread."""
import json, os, sys, time, collections, joblib, numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, '..', 'telemetry'))
from features import load, rates, windows, X, label, ALL
from models import *
from sklearn.metrics import f1_score, recall_score, roc_auc_score
D = os.environ.get('EBD_DATA', '/work9/data'); ALPHA = 0.01; KAPPA = -np.log10(0.05)
V1_DET = ('GMM', 'COPOD'); V2_DET = ('GMM', 'COPOD', 'kNN'); ALLDET = ('kNN', 'ECOD', 'COPOD', 'HBOS', 'LODA', 'IF', 'GMM')

def sessions():
    S = [json.loads(l) for l in open(f'{D}/sessions.jsonl')]; W = windows(rates(load(f'{D}/tel.jsonl'))); by = collections.OrderedDict()
    for w, s, y in label(W, S): by.setdefault(id(s), (s, []))[1].append((w, y))
    return list(by.values())
def stack(sess, keep=False):
    Ws = [(w, y) for s, L in sess for w, y in L if keep or y >= 0]
    return X([w for w, _ in Ws]), np.array([y for _, y in Ws])

class V1:
    def __init__(s, fit_b, cal_b, att_X, att_y):
        s.det = {q: Conformal(Det(q).fit(fit_b), cal_b) for q in V1_DET}; s.clf = RF06(att_X, att_y)
    def p(s, x): return cauchy([c.p(x) for c in s.det.values()])
    def confirm(s, p): return k_of_n((p <= ALPHA).astype(int))
class V2:
    def __init__(s, fit_b, cal_b, cal_seqs, att_X, att_y, dets=V2_DET, mondrian=False, clf='rf06aug'):
        s.cut = float(np.median(fit_b[:, 0])) if mondrian else None
        s.det = {q: MondrianEVT(Det(q).fit(fit_b), cal_b, s.cut) for q in dets}
        mx = max(cusum_path(s.p(x), KAPPA).max() for x in cal_seqs)       # largest CUSUM excursion on benign calibration sessions
        s.h = max(2.0, 1.25 * mx)
        s.clf = None if clf is None else (RF06Aug(att_X, att_y) if clf == 'rf06aug' else OOBConformalRF(att_X, att_y) if clf == 'oob' else RF06(att_X, att_y))
    def p(s, x): return cauchy([c.p(x) for c in s.det.values()])
    def confirm(s, p): return cusum(p, KAPPA, s.h)[0]

def load_online():
    A = np.load(f'{D}/online_training.npz'); seqs = [A[k] for k in sorted((k for k in A.files if k.startswith('seq')), key=lambda k: int(k[3:]))]
    return dict(v1=V1(A['fit'], A['cal'], A['Xtr'], A['ytr']), v2=V2(A['fit'], A['cal'], seqs, A['Xtr'], A['ytr']))

def evaluate(SS, rot, mar):
    a, b, c = rot; rep = lambda r: [v for v in SS if v[0].get('rep') == r]
    fit_b, _ = stack([v for v in rep(a) if v[0]['kind'] == 'benign']); cal_b, _ = stack([v for v in rep(b) if v[0]['kind'] == 'benign'])
    cal_seqs = [X([w for w, _ in L]) for s, L in rep(b) if s['kind'] == 'benign']
    lab = lambda sess: [(w, s['name']) for s, L in sess for w, y in L if y == 1 and s['kind'] == 'attack']
    tr = lab(rep(a) + rep(b)); te = lab(rep(c)); Xtr = X([w for w, _ in tr]); ytr = np.array([n for _, n in tr]); Xte_a = X([w for w, _ in te]); yte_a = np.array([n for _, n in te])
    Xte, yte = stack(rep(c)); Xm = [X([w for w, _ in L]) for _, L in mar if len(L) > 5]
    t0 = time.time(); M = dict(v1=V1(fit_b, cal_b, Xtr, ytr)); t1 = time.time(); M['v2'] = V2(fit_b, cal_b, cal_seqs, Xtr, ytr); t2 = time.time()
    R = dict(rot=rot, n_fit=len(fit_b), n_cal=len(cal_b), n_test=len(yte), mar_min=sum(s['t1'] - s['t0'] for s, _ in mar) / 60, fit_s=dict(v1=t1 - t0, v2=t2 - t1))
    for k, m in M.items():
        p = m.p(Xte); yh = (p <= ALPHA).astype(int); pm = [m.p(x) for x in Xm]; fm = np.concatenate([(q <= ALPHA).astype(int) for q in pm])
        e = dict(rec=recall_score(yte, yh), f1=f1_score(yte, yh), fpr_test=float(yh[yte == 0].mean()), fpr_mar=float(fm.mean()), auc=roc_auc_score(yte, -np.log(p)),
                 conf_mar=sum(n_triggers(m.confirm(q)) for q in pm))
        if k == 'v2': e['h'] = float(m.h)
        PT = {}; delays = []
        for s, L in rep(c):
            x = X([w for w, _ in L]); y = np.array([y for _, y in L]); ts = np.array([w['ts'] for w, _ in L]); q = m.p(x); f = (q <= ALPHA).astype(int); t = m.confirm(q)
            r = dict(rec=float(f[y == 1].mean()) if (y == 1).any() else None, fpr=float(f[y == 0].mean()) if (y == 0).any() else None)
            if s['kind'] == 'attack':
                post = np.where((t == 1) & (ts >= s['a0']))[0]; r['delay'] = float(ts[post[0]] - s['a0']) if len(post) else None; r['early'] = n_triggers(t[ts < s['a0']])
                if r['delay'] is not None: delays.append(r['delay'])
            else: r['conf'] = n_triggers(t)
            PT[s['name']] = r
        e['per_type'] = PT; e['delay_mean'] = float(np.mean(delays)) if delays else None; e['confirmed'] = len(delays)
        e['conf_benign_test'] = sum(v.get('conf', 0) for v in PT.values())
        pred = m.clf.predict(Xte_a); e['attr_acc'] = float(np.mean(pred == yte_a)); e['attr_unknown'] = float(np.mean(pred == 'unknown'))
        lo = {}
        for fam in sorted(set(ytr) & set(yte_a)):
            keep = ytr != fam; c2 = RF06(Xtr[keep], ytr[keep]) if k == 'v1' else RF06Aug(Xtr[keep], ytr[keep]); pr = c2.predict(Xte_a[yte_a == fam])
            lo[fam] = dict(unknown=float(np.mean(pr == 'unknown')), wrong=float(np.mean(pr != 'unknown')))
        e['lofo'] = lo; e['lofo_unknown_mean'] = float(np.mean([v['unknown'] for v in lo.values()]))
        R[k] = e
    # ablation of the v2 components (confirmation and calibration), same split
    R['ablation'] = {}
    for name, kw in (('v1+tail+cusum', dict(dets=V1_DET)), ('v2', {}), ('v2+mondrian', dict(mondrian=True))):
        m = V2(fit_b, cal_b, cal_seqs, None, None, clf=None, **kw); dl = []; cb = 0
        for s_, L in rep(c):
            x = X([w for w, _ in L]); ts = np.array([w['ts'] for w, _ in L]); t = m.confirm(m.p(x))
            if s_['kind'] == 'attack':
                post = np.where((t == 1) & (ts >= s_['a0']))[0]; dl.append(float(ts[post[0]] - s_['a0']) if len(post) else None)
            else: cb += n_triggers(t)
        p = m.p(Xte); yh = (p <= ALPHA).astype(int)
        R['ablation'][name] = dict(delay_mean=float(np.mean([d for d in dl if d is not None])) if any(d is not None for d in dl) else None, missed=sum(d is None for d in dl), conf_benign_test=cb,
                                   conf_mar=sum(n_triggers(m.confirm(m.p(x))) for x in Xm), fpr_test=float(yh[yte == 0].mean()), rec=float(yh[yte == 1].mean()))
    for name, mk in (('rf06', lambda a, b: RF06(a, b)), ('rf06aug', lambda a, b: RF06Aug(a, b)), ('oob', lambda a, b: OOBConformalRF(a, b))):
        cl = mk(Xtr, ytr); pr = cl.predict(Xte_a); un = []
        for fam in sorted(set(ytr) & set(yte_a)):
            k_ = ytr != fam; un.append(float(np.mean(mk(Xtr[k_], ytr[k_]).predict(Xte_a[yte_a == fam]) == 'unknown')))
        R['ablation']['attr_' + name] = dict(acc=float(np.mean(pr == yte_a)), lofo_unknown=float(np.mean(un)))
    # every single detector, pooled calibration (v1) against Mondrian-EVT calibration (v2)
    R['single'] = {}
    for q in ALLDET:
        d = Det(q).fit(fit_b); cut = float(np.median(fit_b[:, 0]))
        for cn, cf in (('pooled', Conformal(d, cal_b)), ('mondrian', MondrianEVT(d, cal_b, cut))):
            p = cf.p(Xte); yh = (p <= ALPHA).astype(int); fm = np.concatenate([(cf.p(x) <= ALPHA).astype(int) for x in Xm])
            R['single'][f'{q}|{cn}'] = dict(rec=recall_score(yte, yh), f1=f1_score(yte, yh), fpr_test=float(yh[yte == 0].mean()), fpr_mar=float(fm.mean()), auc=roc_auc_score(yte, d.score(Xte)))
    if rot == (1, 2, 3):          # training material of the online detectors (they are re-fitted deterministically from it)
        np.savez(f'{D}/online_training.npz', fit=fit_b, cal=cal_b, Xtr=Xtr, ytr=ytr, **{f'seq{i}': x for i, x in enumerate(cal_seqs)})
    return R, M

def main():
    SS = sessions(); mar = [v for v in SS if v[0]['name'] == 'marathon']; out = {}
    for rot in ((1, 2, 3), (2, 3, 1), (3, 1, 2)):
        R, M = evaluate(SS, rot, mar); out['%d%d%d' % rot] = R
        print(rot, {k: {kk: (round(v, 4) if isinstance(v, float) else v) for kk, v in R[k].items() if kk not in ('per_type', 'lofo')} for k in ('v1', 'v2')}, flush=True)
    json.dump(out, open(f'{D}/detection_eval.json', 'w'), indent=1, default=str)
if __name__ == '__main__': main()
