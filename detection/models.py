"""Detectors and decision rules of the previous study (v1) and of the proposed design (v2).

v1: one-class detectors fitted on benign windows, inductive conformal p-values from one pooled calibration set,
    Cauchy combination of GMM and COPOD, a window is flagged when p <= alpha, an attack is confirmed when three of
    the last four windows are flagged; random-forest attribution with a fixed probability threshold of 0.6.
v2: (1) generalized-Pareto tail extension: scores beyond the calibration range receive p-values below 1/(n+1)
        estimated from the tail of the calibration scores, which leaves every decision at alpha >= 1/(n+1) unchanged;
    (2) Cauchy combination of GMM, COPOD and kNN;
    (3) CUSUM confirmation on the evidence -log10 p, with the threshold set on calibration data only;
    (4) random-forest attribution trained on jitter-augmented windows (threshold 0.6 as in v1).
    Evaluated and rejected in the ablation: Mondrian (per-load-regime) calibration and class-conditional conformal
    attribution from out-of-bag probabilities (OOBConformalRF).
"""
import numpy as np, warnings
from scipy.stats import genpareto
from sklearn.preprocessing import StandardScaler
from sklearn.neighbors import NearestNeighbors
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.mixture import GaussianMixture
from pyod.models.ecod import ECOD
from pyod.models.copod import COPOD
from pyod.models.hbos import HBOS
from pyod.models.loda import LODA
warnings.filterwarnings('ignore')

class Det:
    """one-class detector; higher score = more anomalous"""
    def __init__(s, kind): s.kind = kind
    def fit(s, Xb):
        s.sc = StandardScaler().fit(Xb); Z = s.sc.transform(Xb); k = s.kind
        if k == 'kNN': s.m = NearestNeighbors(n_neighbors=5).fit(Z); s.f = lambda z: s.m.kneighbors(z, 5)[0].mean(1)
        elif k == 'ECOD': s.m = ECOD().fit(Z); s.f = s.m.decision_function
        elif k == 'COPOD': s.m = COPOD().fit(Z); s.f = s.m.decision_function
        elif k == 'HBOS': s.m = HBOS(n_bins=20).fit(Z); s.f = s.m.decision_function
        elif k == 'LODA': s.m = LODA(n_bins=20, n_random_cuts=100).fit(Z); s.f = s.m.decision_function
        elif k == 'IF': s.m = IsolationForest(n_estimators=200, random_state=0).fit(Z); s.f = lambda z: -s.m.score_samples(z)
        elif k == 'GMM': s.m = GaussianMixture(3, random_state=0, reg_covar=1e-3).fit(Z); s.f = lambda z: -s.m.score_samples(z)
        s.train_scores = np.sort(s.f(Z)); return s
    def score(s, X): return s.f(s.sc.transform(X))

class Conformal:
    """v1: pooled inductive conformal p-values"""
    def __init__(s, det, Xcal): s.d = det; s.cal = np.sort(det.score(Xcal)); s.n = len(s.cal)
    def p(s, X):
        sc = s.d.score(X); return (1 + s.n - np.searchsorted(s.cal, sc, side='left')) / (s.n + 1)

def regime(X, cut):
    """load regime of a window from its received-packet rate (column 0 is log1p of packets per second); cut=None: one regime"""
    return np.zeros(len(X), int) if cut is None else (X[:, 0] > cut).astype(int)

class MondrianEVT:
    """v2: Mondrian (per-regime) conformal p-values with a generalized-Pareto extension beyond the calibration range"""
    def __init__(s, det, Xcal, cut, tail=0.15):
        s.d = det; s.cut = cut; sc = det.score(Xcal); r = regime(Xcal, cut); s.cal = {}; s.gp = {}
        for g in (0, 1):
            c = np.sort(sc[r == g])
            if len(c) == 0: continue
            s.cal[g] = c
            u = c[int((1 - tail) * (len(c) - 1))]; ex = c[c > u] - u               # peaks over the threshold u
            try: xi, _, beta = genpareto.fit(ex, floc=0); s.gp[g] = (u, xi, beta, len(ex) / len(c))
            except Exception: s.gp[g] = None
    def p(s, X):
        sc = s.d.score(X); r = regime(X, s.cut); out = np.empty(len(sc))
        for g in (0, 1):
            m = r == g
            if not m.any() or g not in s.cal: continue
            c = s.cal[g]; n = len(c); p = (1 + n - np.searchsorted(c, sc[m], side='left')) / (n + 1)
            if s.gp[g] is not None:                                                # only scores above every calibration score
                u, xi, beta, z = s.gp[g]; top = sc[m] > c[-1]
                if top.any(): p[top] = np.minimum(1 / (n + 1), z * genpareto.sf(sc[m][top] - u, xi, 0, beta))
            out[m] = np.maximum(p, 1e-12)
        return out

def cauchy(ps):
    p = np.clip(np.asarray(ps, float), 1e-15, 1 - 1e-15); T = np.mean(np.tan((0.5 - p) * np.pi), axis=0)
    return np.clip(0.5 - np.arctan(T) / np.pi, 1e-15, 1)

def k_of_n(flags, k=3, n=4):
    return np.array([int(flags[max(0, i - n + 1):i + 1].sum() >= k) for i in range(len(flags))])

def cusum(p, kappa, h):
    """S_t = max(0, S_{t-1} + (-log10 p_t) - kappa); confirmed while S_t >= h"""
    S = 0.0; out = np.zeros(len(p), int); path = np.zeros(len(p))
    for i, v in enumerate(p):
        S = max(0.0, S + (-np.log10(v)) - kappa); path[i] = S; out[i] = int(S >= h)
    return out, path

def cusum_path(p, kappa):
    return cusum(p, kappa, np.inf)[1]

def n_triggers(t, gap=30):
    c, last = 0, -1e9
    for i, v in enumerate(t):
        if v and (i == 0 or not t[i - 1]) and i - last > gap: c += 1; last = i
    return c

# ---- attribution -------------------------------------------------------------------------------------------------
class RF06:
    """v1: random forest, 'unknown' when the top probability is below 0.6"""
    def __init__(s, X, y): s.m = RandomForestClassifier(300, random_state=0).fit(X, y); s.classes_ = s.m.classes_
    def predict(s, X):
        P = s.m.predict_proba(X); return np.where(P.max(1) >= 0.6, s.classes_[P.argmax(1)], 'unknown')

def augment(X, y, copies=3, seed=0, rate_cols=(0, 1, 2, 3, 5, 6, 7)):
    """jitter the rate features (log space) by a factor in [0.6, 1.4] to cover changes in attack intensity"""
    rnd = np.random.RandomState(seed); Xs = [X]; ys = [y]
    for _ in range(copies):
        Z = X.copy(); f = np.log(rnd.uniform(0.6, 1.4, size=(len(X), 1)))
        for c in rate_cols: Z[:, c] = np.log1p(np.expm1(Z[:, c]) * np.exp(f[:, 0]))
        Xs.append(Z); ys.append(y)
    return np.vstack(Xs), np.concatenate(ys)

class RF06Aug(RF06):
    """v2: the same forest and threshold, trained on jitter-augmented windows"""
    def __init__(s, X, y): Xa, ya = augment(X, np.asarray(y)); super().__init__(Xa, ya)

class OOBConformalRF:
    """v2: class-conditional conformal p-values from out-of-bag probabilities; 'unknown' when max p < eps"""
    def __init__(s, X, y, eps=0.05, aug=True):
        if aug: X, y = augment(X, np.asarray(y))
        s.m = RandomForestClassifier(300, random_state=0, oob_score=True, min_samples_leaf=2).fit(X, y); s.classes_ = s.m.classes_; s.eps = eps
        oob = np.nan_to_num(s.m.oob_decision_function_); yi = np.searchsorted(s.classes_, y)
        s.cal = {c: np.sort(1 - oob[yi == i, i]) for i, c in enumerate(s.classes_)}
    def pvals(s, X):
        P = s.m.predict_proba(X); out = np.zeros_like(P)
        for i, c in enumerate(s.classes_):
            a = s.cal[c]; n = len(a); out[:, i] = (1 + n - np.searchsorted(a, 1 - P[:, i], side='left')) / (n + 1)
        return out
    def predict(s, X):
        pv = s.pvals(X); return np.where(pv.max(1) >= s.eps, s.classes_[pv.argmax(1)], 'unknown')
