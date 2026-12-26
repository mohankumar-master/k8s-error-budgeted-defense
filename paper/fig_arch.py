"""Figure 1: the three error-budgeted stages, the changes of the proposed design and the Jenkins jobs that run them."""
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt, os
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
plt.rcParams['font.family'] = 'Liberation Serif'
fig, ax = plt.subplots(figsize=(6.6, 3.25), dpi=300); ax.set_xlim(0, 20); ax.set_ylim(0, 10); ax.axis('off')
def box(x, y, w, h, t, fc='#ffffff', fs=7, bold=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0.02,rounding_size=0.2', fc=fc, ec='#222222', lw=0.6))
    ax.text(x + w / 2, y + h / 2, t, ha='center', va='center', fontsize=fs, linespacing=1.15, fontweight='bold' if bold else 'normal')
def arr(x1, y1, x2, y2, dash=False):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle='-|>', mutation_scale=7, lw=0.6, color='#222222', linestyle='--' if dash else '-'))
C1, C2, C3, C4, CN = '#dbe8f5', '#fbe5d6', '#e2f0d9', '#eeeeee', '#fff2cc'
box(0.1, 8.6, 19.8, 1.1, 'Jenkins:  ebd-admission  |  ebd-detection  |  ebd-response-matrix  ->  policy derivation  |  ebd-end-to-end   (orchestrated by ebd-full, code from Git)', C4, 7)
# stage 1
box(0.1, 4.3, 6.2, 3.8, '', C1); ax.text(3.2, 7.75, 'Stage 1: admission', ha='center', fontsize=7.5, fontweight='bold')
box(0.4, 6.1, 5.6, 1.2, 'Integrity key: layer replay against\npackage and wheel records', '#ffffff', 6.5)
box(0.4, 4.6, 5.6, 1.2, 'Risk key: fixable finding x\nfootprint of the pod spec < budget', '#ffffff', 6.5)
# stage 2
box(6.9, 4.3, 6.2, 3.8, '', C2); ax.text(10.0, 7.75, 'Stage 2: detection and attribution', ha='center', fontsize=7.5, fontweight='bold')
box(7.2, 6.1, 5.6, 1.2, 'Per-pod telemetry (13 features)\none-class detectors -> p-values', '#ffffff', 6.5)
box(7.2, 4.6, 5.6, 1.2, 'Cauchy combination, confirmation,\nopen-set family attribution', '#ffffff', 6.5)
# stage 3
box(13.7, 4.3, 6.2, 3.8, '', C3); ax.text(16.8, 7.75, 'Stage 3: graduated response', ha='center', fontsize=7.5, fontweight='bold')
box(14.0, 6.1, 5.6, 1.2, 'none | block source | isolate |\nrebuild in place | relocate', '#ffffff', 6.5)
box(14.0, 4.6, 5.6, 1.2, 'hash-chained state log handed\nover and verified on every move', '#ffffff', 6.5)
arr(6.3, 6.2, 6.9, 6.2); arr(13.1, 6.2, 13.7, 6.2)
for x in (3.2, 10.0, 16.8): arr(x, 8.6, x, 8.1, dash=True)
# proposed changes
ax.text(0.1, 3.55, 'Changes of the proposed design (v2) over the previous study (v1)', fontsize=7.5, fontweight='bold')
box(0.1, 0.2, 6.2, 2.9, 'Reference digest index of golden\nimages: rewritten package records\n(alteration t5) are refused', CN, 6.5)
box(6.9, 0.2, 6.2, 2.9, 'Mondrian calibration per load regime,\ngeneralized-Pareto tail, CUSUM\nconfirmation, OOB-conformal\nopen-set attribution with augmentation', CN, 6.5)
box(13.7, 0.2, 6.2, 2.9, 'Policy derived from the measured\nresponse matrix; handover on a separate\nserver; isolation that also purges\nestablished flows', CN, 6.5)

fig.tight_layout(pad=0.05); fig.savefig(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fig', 'fig1_architecture.png')); print('ok')
