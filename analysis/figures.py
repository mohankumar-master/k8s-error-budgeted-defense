"""Figures 2-7 of the article from results/summary.json."""
import json, os, numpy as np, matplotlib
matplotlib.use('Agg'); import matplotlib.pyplot as plt
HERE = os.path.dirname(os.path.abspath(__file__)); S = json.load(open(os.path.join(HERE, '..', 'results', 'summary.json'))); FD = os.path.join(HERE, '..', 'paper', 'fig'); os.makedirs(FD, exist_ok=True)
plt.rcParams.update({'font.family': 'Liberation Serif', 'font.size': 8, 'axes.linewidth': 0.6, 'xtick.major.width': 0.6, 'ytick.major.width': 0.6, 'legend.frameon': False})
C1, C2, C3 = '#9aa5b1', '#2f6f9f', '#d9822b'          # previous (v1), proposed (v2), relocate-always
FAM = ['A1_synflood', 'A2_httpflood', 'A3_slowconn', 'A4_portscan', 'A5_miner', 'A6_syncrowd']
FN = {'A1_synflood': 'SYN flood', 'A2_httpflood': 'HTTP flood', 'A3_slowconn': 'Slow conn.', 'A4_portscan': 'Port scan', 'A5_miner': 'Cryptominer', 'A6_syncrowd': 'SYN flood\n+ crowd'}
def save(fig, name): fig.tight_layout(pad=0.3); fig.savefig(os.path.join(FD, name), dpi=300); plt.close(fig)
def lab(ax, bars, fmt='{:.0f}', dy=1.0, fs=6.5):
    for b in bars:
        h = b.get_height(); ax.text(b.get_x() + b.get_width() / 2, h + dy, fmt.format(h), ha='center', va='bottom', fontsize=fs)

def fig_admission():
    A = S['admission']; cls = ['clean', 't1', 't2', 't3', 't4', 't5']; nm = ['Clean\n(false refusal)', 't1 packaged\nbinary', 't2 packaged\nmodule', 't3 unpackaged\nscript', 't4 library\npreload', 't5 binary +\nrewritten record']
    fig, ax = plt.subplots(1, 2, figsize=(6.6, 1.8), gridspec_kw=dict(width_ratios=[2.3, 1]))
    x = np.arange(len(cls)); w = 0.38
    for k, (m, c, l) in enumerate((('v1', C1, 'Previous (v1)'), ('v2', C2, 'Proposed (v2)'))):
        d = A[m]['detection']; y = [100 * d[a]['refused_integrity'] / d[a]['n'] for a in cls]
        lab(ax[0], ax[0].bar(x + (k - 0.5) * w, y, w, color=c, label=l))
    ax[0].set_xticks(x); ax[0].set_xticklabels(nm, fontsize=6.5); ax[0].set_ylabel('Images refused by the integrity key (%)'); ax[0].set_ylim(0, 118); ax[0].legend(loc='upper left', ncol=2, fontsize=7)
    sp = ['hardened', 'default', 'hostpath']
    for k, (m, c) in enumerate((('v1', C1), ('v2', C2))):
        y = [100 * A[m]['spec'][s]['admitted'] / A[m]['spec'][s]['n'] for s in sp]
        lab(ax[1], ax[1].bar(np.arange(3) + (k - 0.5) * w, y, w, color=c))
    ax[1].set_xticks(range(3)); ax[1].set_xticklabels(['Hardened', 'Default', 'Privileged +\nhost path'], fontsize=6.5); ax[1].set_ylabel('Clean images admitted (%)'); ax[1].set_ylim(0, 118)
    ax[0].set_title('(a) Integrity key per alteration class', fontsize=8); ax[1].set_title('(b) Risk key per pod specification', fontsize=8)
    save(fig, 'fig2_admission.png')

def fig_calibration():
    D = S['detection']['123']['single']; dets = ['kNN', 'ECOD', 'COPOD', 'HBOS', 'LODA', 'IF', 'GMM']
    fig, ax = plt.subplots(1, 2, figsize=(6.6, 2.2)); x = np.arange(len(dets)); w = 0.38
    for j, (key, t) in enumerate((('fpr_test', '(a) Test repetition'), ('fpr_mar', '(b) Continuous benign run'))):
        for k, (cn, c, l) in enumerate((('pooled', C2, 'Pooled calibration (adopted)'), ('mondrian', C1, 'Mondrian calibration (ablation)'))):
            y = [100 * D[f'{d}|{cn}'][key] for d in dets]; lab(ax[j], ax[j].bar(x + (k - 0.5) * w, y, w, color=c, label=l), '{:.1f}', 0.15, 6)
        ax[j].axhline(1.0, color='k', lw=0.7, ls='--'); ax[j].text(-0.45, 1.08, 'nominal 1%', ha='left', va='bottom', fontsize=6.5)
        ax[j].set_xticks(x); ax[j].set_xticklabels(dets); ax[j].set_title(t, fontsize=8); ax[j].set_ylabel('False-alarm rate at α = 0.01 (%)')
        ax[j].set_ylim(0, max(3.0, 1.25 * max(100 * D[f'{d}|{cn}'][key] for d in dets for cn in ('pooled', 'mondrian'))))
    ax[0].legend(loc='upper center', fontsize=6.5); save(fig, 'fig4_calibration.png')

def fig_detection():
    D = S['detection']; rots = ['123', '231', '312']
    fig, ax = plt.subplots(1, 2, figsize=(6.6, 2.05), gridspec_kw=dict(width_ratios=[1.6, 1])); x = np.arange(len(FAM)); w = 0.38
    for k, (m, c, l) in enumerate((('v1', C1, 'Previous (v1): 3 of 4 windows'), ('v2', C2, 'Proposed (v2): CUSUM'))):
        ys = np.array([[D[r][m]['per_type'][f]['delay'] if D[r][m]['per_type'][f]['delay'] is not None else np.nan for f in FAM] for r in rots])
        mu, sd = np.nanmean(ys, 0), np.nanstd(ys, 0)
        b = ax[0].bar(x + (k - 0.5) * w, mu, w, yerr=sd, color=c, label=l, error_kw=dict(lw=0.6, capsize=1.5)); lab(ax[0], b, '{:.1f}', 0.25, 6)
    ax[0].set_xticks(x); ax[0].set_xticklabels([FN[f] for f in FAM], fontsize=6.5); ax[0].set_ylabel('Delay to confirmation (s)'); ax[0].legend(fontsize=6.5, loc='upper right'); ax[0].set_title('(a) Confirmation delay, mean ± sd of three rotations', fontsize=8)
    met = [('attr_acc', 'Attribution\naccuracy'), ('lofo_unknown_mean', 'Withheld family\ndeclared unknown'), ('rec', 'Window\nrecall')]
    x2 = np.arange(len(met))
    for k, (m, c) in enumerate((('v1', C1), ('v2', C2))):
        ys = np.array([[100 * D[r][m][q] for q, _ in met] for r in rots]); b = ax[1].bar(x2 + (k - 0.5) * w, ys.mean(0), w, yerr=ys.std(0), color=c, error_kw=dict(lw=0.6, capsize=1.5)); lab(ax[1], b, '{:.0f}', 1.5, 6)
    ax[1].set_xticks(x2); ax[1].set_xticklabels([t for _, t in met], fontsize=6.5); ax[1].set_ylabel('%'); ax[1].set_ylim(0, 119); ax[1].set_title('(b) Detection and attribution', fontsize=8)
    save(fig, 'fig3_detection.png')

def fig_matrix():
    M = S['matrix']; R = ['none', 'block', 'isolate', 'relocate', 'rebuild']; RN = ['None', 'Block', 'Isolate', 'Relocate', 'Rebuild']
    fig, ax = plt.subplots(1, 2, figsize=(6.6, 2.3))
    for j, (impl, t) in enumerate((('v1', '(a) Previous implementation (v1)'), ('v2', '(b) Proposed implementation (v2)'))):
        Z = np.full((len(FAM), len(R)), np.nan)
        for a, f in enumerate(FAM):
            for b, r in enumerate(R):
                c = M.get(impl, {}).get(f'{f}|{r}') or (M.get('v2', {}).get(f'{f}|{r}') if r in ('none', 'block') else None)
                if c and c['served'] is not None: Z[a, b] = 100 * c['served']
        im = ax[j].imshow(Z, cmap='RdYlGn', vmin=0, vmax=100, aspect='auto')
        for a in range(len(FAM)):
            for b in range(len(R)):
                if not np.isnan(Z[a, b]): ax[j].text(b, a, f'{Z[a, b]:.0f}', ha='center', va='center', fontsize=6.5)
        pol = (S.get('policy_v2') or {}).get('policy', {}) if impl == 'v2' else {'A1_synflood': 'relocate', 'A6_syncrowd': 'relocate', 'A2_httpflood': 'block', 'A3_slowconn': 'block', 'A4_portscan': 'block', 'A5_miner': 'rebuild'}
        for a, f in enumerate(FAM):
            if f in pol: ax[j].add_patch(plt.Rectangle((R.index(pol[f]) - 0.5, a - 0.5), 1, 1, fill=False, ec='k', lw=1.4))
        ax[j].set_xticks(range(len(R))); ax[j].set_xticklabels(RN, fontsize=6.5); ax[j].set_yticks(range(len(FAM))); ax[j].set_yticklabels([FN[f].replace('\n', ' ') for f in FAM] if j == 0 else [], fontsize=6.5); ax[j].set_title(t, fontsize=8)
    cb = fig.colorbar(im, ax=ax, fraction=0.025, pad=0.02); cb.set_label('Client requests served (%)', fontsize=7)
    fig.savefig(os.path.join(FD, 'fig5_matrix.png'), dpi=300, bbox_inches='tight'); plt.close(fig)

def e2e_by_policy():
    out = {}
    for tag, r in S['e2e'].items(): out.setdefault(r['policy'], []).append(r)
    return out
def fig_e2e():
    E = e2e_by_policy(); P = [('relocate', C3, 'Relocate always'), ('v1', C1, 'Previous graduated (v1)'), ('v2', C2, 'Proposed (v2)')]
    fig, ax = plt.subplots(1, 2, figsize=(6.6, 2.1), gridspec_kw=dict(width_ratios=[1.7, 1])); x = np.arange(len(FAM)); w = 0.27
    for k, (p, c, l) in enumerate(P):
        if p not in E: continue
        ys = np.array([[100 * r['per_family'][f]['served'] for f in FAM] for r in E[p]]); b = ax[0].bar(x + (k - 1) * w, ys.mean(0), w, color=c, label=l); lab(ax[0], b, '{:.0f}', 1.0, 5.5)
    ax[0].set_xticks(x); ax[0].set_xticklabels([FN[f] for f in FAM], fontsize=6.5); ax[0].set_ylabel('Client requests served during attack (%)'); ax[0].set_ylim(0, 135); ax[0].legend(fontsize=6.5, ncol=3, loc='upper center'); ax[0].set_title('(a) Client success per attack family', fontsize=8)
    met = [('relocations', 'Relocations'), ('failed', 'Failed\nresponses'), ('refused', 'Refused\nwrites / 50'), ('false_responses', 'Responses\nbetween attacks')]
    x2 = np.arange(len(met))
    for k, (p, c, l) in enumerate(P):
        if p not in E: continue
        ys = np.array([[r[q] / (50 if q == 'refused' else 1) for q, _ in met] for r in E[p]]); b = ax[1].bar(x2 + (k - 1) * w, ys.mean(0), w, color=c); lab(ax[1], b, '{:.1f}', 0.1, 5.5)
    ax[1].set_xticks(x2); ax[1].set_xticklabels([t for _, t in met], fontsize=6.5); ax[1].set_ylabel('Count per 12 attacks'); ax[1].set_title('(b) Operational cost', fontsize=8)
    save(fig, 'fig6_end_to_end.png')

if __name__ == '__main__':
    for f in (fig_admission, fig_calibration, fig_detection, fig_matrix, fig_e2e):
        try: f(); print('ok', f.__name__)
        except Exception as e: print('skip', f.__name__, repr(e))
