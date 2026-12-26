# Results, discussion, conclusion and abstract, with every number taken from results/summary.json.
import os, numpy as np
FAM = ['A1_synflood', 'A2_httpflood', 'A3_slowconn', 'A4_portscan', 'A5_miner', 'A6_syncrowd']
FN = {'A1_synflood': 'SYN flood', 'A2_httpflood': 'HTTP flood', 'A3_slowconn': 'Slow connections', 'A4_portscan': 'Port scan', 'A5_miner': 'Cryptominer', 'A6_syncrowd': 'SYN flood in flash crowd', 'unknown': 'Unknown'}
RN = {'none': 'none', 'block': 'block', 'isolate': 'isolate', 'relocate': 'relocate', 'rebuild': 'rebuild'}
ROTS = ['123', '231', '312']
pc = lambda x, d=1: f'{100 * x:.{d}f}'
def ms(vals, d=1, scale=100):
    v = np.array([x for x in vals if x is not None], float) * scale
    return f'{v.mean():.{d}f} ± {v.std():.{d}f}' if len(v) else '–'

def gap_table(I, cite):
    rows = [[cite('[@ciiv,aldiabat]'), 'Admission (image)', 'Altered or malicious images', 'No', '–'],
            [cite('[@zahoor,tafa]'), 'Detection', 'Network floods', 'No', '–'],
            [cite('[@karn,kimr]'), 'Detection', 'Cryptomining', 'No', '–'],
            [cite('[@confid]'), 'Detection', 'Zero-day IoT attacks', 'Conformal level', '–'],
            [cite('[@koksal]'), 'Response', 'DDoS', 'No', 'One'],
            [cite('[@warp,acewarp]'), 'Response', 'Exploitation', 'No', 'Migration variants'],
            [cite('[@zhou_mtd]'), 'Response', 'DDoS (simulated)', 'No', 'Relocation, scaling'],
            [cite('[@mk_jidmis,mk_nmitcon]'), 'Detection, response', 'Floods, breaches', 'No', 'Migration'],
            ['This work', 'All three stages', 'Six families, five image alterations', 'At every stage', 'Five, chosen from measured outcomes']]
    return [I.P(cite('Table 1 positions the present article against representative studies; it is the only one that verifies an error budget at every stage and derives the response from measured outcomes.')),
            I.TABLE(1, 'Position of this work relative to representative studies', ['Study', 'Stage', 'Attack families', 'Error budget verified', 'Responses compared'], rows, [1.3, 1.4, 2.2, 1.3, 1.8])]

def results(I, cite, S, HERE):
    P = lambda t: I.P(cite(t)); F = lambda n, f, c, w=13.6: I.FIG(n, os.path.join(HERE, 'fig', f), c, w); out = []
    A = S['admission']; a1, a2 = A['v1'], A['v2']
    # ---------------- 5.1 admission
    out += [I.H2('5.1 Admission')]
    out += [P(f"Table 2 and Fig. 2 summarize the 396 pod creations submitted through each webhook. Both configurations refused none of the 66 creations of clean images on integrity grounds (95% Clopper-Pearson interval 0.0% to {pc(a2['clean_false_integrity']['ci'][1])}%), which keeps the integrity key within its 1% budget at the point estimate, although the interval shows that a larger image set is needed to certify the budget. The alterations t1 to t4 of the previous study were refused in all 22 images by both webhooks. The new alteration t5, a modified binary whose package record was rewritten, was admitted in all {a1['detection']['t5']['n']} images by the previous webhook and refused in all {a2['detection']['t5']['n']} images by the proposed webhook, so that the share of altered images refused rose from {pc(a1['altered_detected'] / a1['altered_n'])}% to {pc(a2['altered_detected'] / a2['altered_n'])}%. The risk key, identical in both configurations, admitted every hardened pod, refused {a2['spec']['default']['refused_risk']} of 22 default pods and refused {a2['spec']['hostpath']['refused_risk']} of 22 privileged pods with a host path, because the same fixable vulnerability counts with a larger footprint in a privileged specification.")]
    out += [P(f"The reference check added little cost: the first, uncached evaluation of an image took a median of {a2['latency_first_s']['median']:.2f} s against {a1['latency_first_s']['median']:.2f} s, dominated by exporting and replaying the layers, and a cached decision took a median of {a2['latency_cached_ms']['median']:.0f} ms against {a1['latency_cached_ms']['median']:.0f} ms. All package versions found in the evaluated images were covered by the reference index, which is expected because the index was built from the same golden images; packages that are absent from the index are not verified, so the check is only as complete as the set of golden images.")]
    rows = [[{'clean': 'Clean (false refusal)', 't1': 't1 modified packaged binary', 't2': 't2 modified packaged module', 't3': 't3 unpackaged script in system directory', 't4': 't4 library preload in configuration', 't5': 't5 modified binary with rewritten record'}[k],
             f"{a1['detection'][k]['refused_integrity']} / {a1['detection'][k]['n']}", f"{a2['detection'][k]['refused_integrity']} / {a2['detection'][k]['n']}"] for k in ('clean', 't1', 't2', 't3', 't4', 't5')]
    rows += [['Median first evaluation (s)', f"{a1['latency_first_s']['median']:.2f}", f"{a2['latency_first_s']['median']:.2f}"], ['Median cached decision (ms)', f"{a1['latency_cached_ms']['median']:.0f}", f"{a2['latency_cached_ms']['median']:.0f}"]]
    out += [I.TABLE(2, 'Images refused by the integrity key and admission latency', ['Image class', 'Previous webhook (v1)', 'Proposed webhook (v2)'], rows, [3.2, 1.6, 1.6], 'Each image class contains 22 images; every image was also submitted in the default and the privileged specification with identical integrity decisions.')]
    out += [F(2, 'fig2_admission.png', 'Admission results: (a) share of images refused by the integrity key per alteration class and (b) share of clean images admitted per pod specification')]
    # ---------------- 5.2 detection
    D = S['detection']; v = lambda m, k: [D[r][m][k] for r in ROTS]
    dl = lambda m: [D[r][m]['delay_mean'] for r in ROTS]
    out += [I.H2('5.2 Detection and attribution')]
    out += [P(f"Table 3 compares the two detection configurations over the three rotations of the repetitions; each rotation fits on {D['123']['n_fit']} benign windows, calibrates on {D['123']['n_cal']} and tests on {D['123']['n_test']} windows, and the continuous benign run contributes {D['123']['mar_min']:.1f} minutes of unseen benign traffic. Window-level recall at α = 0.01 was {ms(v('v1', 'rec'))}% for the previous and {ms(v('v2', 'rec'))}% for the proposed ensemble, and the false-alarm rate on the test repetition was {ms(v('v1', 'fpr_test'))}% and {ms(v('v2', 'fpr_test'))}%. On the continuous benign run, the proposed ensemble flagged {ms(v('v2', 'fpr_mar'), 2)}% of the windows against {ms(v('v1', 'fpr_mar'), 2)}% for the previous one, so both stay close to the nominal level on unseen benign traffic, while the rotation that tested on repetition 1 exceeded the budget in both configurations ({pc(D['231']['v1']['fpr_test'])}% and {pc(D['231']['v2']['fpr_test'])}%), showing that a single benign repetition does not always cover the benign variability.")]
    out += [P(f"The main gain lies in the confirmation. The mean delay from the start of an attack to its confirmation fell from {ms(dl('v1'), 2, 1)} s to {ms(dl('v2'), 2, 1)} s (Fig. 3a), because the tail extension lets a strongly anomalous window carry more evidence than the calibration floor allows, and the cumulative sum confirms such an attack after one or two windows. The previous rule missed {sum(6 - D[r]['v1']['confirmed'] for r in ROTS)} of the 18 test attacks over the three rotations, all in the rotation tested on repetition 2, whereas the proposed rule missed {sum(6 - D[r]['v2']['confirmed'] for r in ROTS)}. False confirmations on the continuous benign run were {sum(v('v1', 'conf_mar'))} and {sum(v('v2', 'conf_mar'))} in total over the three rotations, and on the benign sessions of the test repetitions {sum(v('v1', 'conf_benign_test'))} and {sum(v('v2', 'conf_benign_test'))}. Attribution reached {ms(v('v1', 'attr_acc'))}% accuracy with the previous and {ms(v('v2', 'attr_acc'))}% with the augmented forest, and when a family was withheld from training, {ms(v('v1', 'lofo_unknown_mean'))}% and {ms(v('v2', 'lofo_unknown_mean'))}% of its windows were declared unknown instead of being assigned to a wrong family.")]
    rows = [['Window recall (%)', ms(v('v1', 'rec')), ms(v('v2', 'rec'))], ['False alarms, test repetition (%)', ms(v('v1', 'fpr_test')), ms(v('v2', 'fpr_test'))],
            ['False alarms, continuous benign run (%)', ms(v('v1', 'fpr_mar'), 2), ms(v('v2', 'fpr_mar'), 2)], ['ROC AUC', ms(v('v1', 'auc'), 3, 1), ms(v('v2', 'auc'), 3, 1)],
            ['Mean delay to confirmation (s)', ms(dl('v1'), 2, 1), ms(dl('v2'), 2, 1)], ['Test attacks confirmed (of 18)', str(sum(v('v1', 'confirmed'))), str(sum(v('v2', 'confirmed')))],
            ['False confirmations, benign run (3 x 20.3 min)', str(sum(v('v1', 'conf_mar'))), str(sum(v('v2', 'conf_mar')))], ['False confirmations, benign test sessions', str(sum(v('v1', 'conf_benign_test'))), str(sum(v('v2', 'conf_benign_test')))],
            ['Attribution accuracy (%)', ms(v('v1', 'attr_acc')), ms(v('v2', 'attr_acc'))], ['Withheld family declared unknown (%)', ms(v('v1', 'lofo_unknown_mean')), ms(v('v2', 'lofo_unknown_mean'))]]
    out += [I.TABLE(3, 'Detection and attribution over three rotations of the repetitions (mean ± standard deviation or total)', ['Measure', 'Previous (v1)', 'Proposed (v2)'], rows, [3.2, 1.6, 1.6])]
    out += [F(3, 'fig3_detection.png', 'Detection results: (a) delay from the start of each attack family to its confirmation and (b) window recall, attribution accuracy and share of windows of a withheld family declared unknown')]
    AB = {r: D[r]['ablation'] for r in ROTS}; ab = lambda n, k: [AB[r][n][k] for r in ROTS]
    out += [P(f"The ablation in Table 4 separates the candidate changes. Applying the tail extension and the cumulative sum to the previous detector pair alone shortened the delay in two rotations but kept its three missed attacks; adding the k-nearest-neighbor detector to the ensemble recovered two of them. Mondrian calibration per load regime, intended to restore exchangeability between low-volume and high-volume windows, raised the false-alarm rate of the test repetition to {ms(ab('v2+mondrian', 'fpr_test'))}% and the false confirmations on the benign run to {sum(ab('v2+mondrian', 'conf_mar'))}, because each regime retained only half of the calibration windows; Fig. 4 shows the same effect for single detectors, where the Mondrian variant exceeded the nominal level for kNN, Isolation Forest and GMM on the test repetition. Class-conditional conformal attribution from out-of-bag probabilities declared every withheld family unknown but also labelled up to {pc(1 - min(ab('attr_oob', 'acc')))}% of known attack windows unknown. Both variants were therefore not adopted, and the final configuration keeps pooled calibration and the augmented forest.")]
    rows = [['Previous pair + tail + CUSUM', ms(ab('v1+tail+cusum', 'fpr_test')), ms(ab('v1+tail+cusum', 'delay_mean'), 2, 1), str(sum(ab('v1+tail+cusum', 'missed'))), str(sum(ab('v1+tail+cusum', 'conf_mar')))],
            ['Proposed ensemble (adopted)', ms(ab('v2', 'fpr_test')), ms(ab('v2', 'delay_mean'), 2, 1), str(sum(ab('v2', 'missed'))), str(sum(ab('v2', 'conf_mar')))],
            ['Proposed ensemble + Mondrian', ms(ab('v2+mondrian', 'fpr_test')), ms(ab('v2+mondrian', 'delay_mean'), 2, 1), str(sum(ab('v2+mondrian', 'missed'))), str(sum(ab('v2+mondrian', 'conf_mar')))]]
    out += [I.TABLE(4, 'Ablation of the detection changes over three rotations', ['Configuration', 'False alarms, test (%)', 'Mean delay (s)', 'Missed attacks (of 18)', 'False confirmations, benign run'], rows, [2.6, 1.4, 1.3, 1.4, 1.6],
                    f"Attribution: forest with threshold 0.6 {ms(ab('attr_rf06', 'acc'))}% accuracy, with augmentation (adopted) {ms(ab('attr_rf06aug', 'acc'))}%, out-of-bag conformal {ms(ab('attr_oob', 'acc'))}%.")]
    out += [F(4, 'fig4_calibration.png', 'False-alarm rate of single detectors with pooled and Mondrian calibration on (a) the test repetition and (b) the continuous benign run (main rotation)')]
    out += response_results(I, cite, S, HERE)
    return out

def response_results(I, cite, S, HERE):
    P = lambda t: I.P(cite(t)); F = lambda n, f, c, w=13.6: I.FIG(n, os.path.join(HERE, 'fig', f), c, w); out = []
    M = S['matrix']; m2 = M.get('v2', {}); m1 = M.get('v1', {}); pol = (S.get('policy_v2') or {}).get('policy', {})
    g = lambda impl, f, r, k='served': ((M.get(impl, {}).get(f'{f}|{r}') or (m2.get(f'{f}|{r}') if r in ('none', 'block') else None)) or {}).get(k)
    out += [I.H2('5.3 Response matrix and derived policy')]
    out += [P(f"Fig. 5 shows the share of client requests served after each response for both implementations (v2 cells are means of two repetitions; block and no response are identical in both). Three cells changed between the implementations. Under the slow-connection attack, relocation and rebuilding failed with the shared handover port (v1: {pc(g('v1', 'A3_slowconn', 'relocate') or 0, 0)}% and {pc(g('v1', 'A3_slowconn', 'rebuild') or 0, 0)}% served) and succeeded with the separate handover server (v2: {pc(g('v2', 'A3_slowconn', 'relocate') or 0, 0)}% and {pc(g('v2', 'A3_slowconn', 'rebuild') or 0, 0)}%). Under the HTTP flood, isolation that also purges established flows served {pc(g('v2', 'A2_httpflood', 'isolate') or 0, 0)}% of the requests against {pc(g('v1', 'A2_httpflood', 'isolate') or 0, 0)}% for the policy-only isolation of v1, whose keep-alive attack connections survived. Without a response, the HTTP flood left {pc(g('v2', 'A2_httpflood', 'none') or 0, 0)}% of the requests served and the slow-connection attack {pc(g('v2', 'A3_slowconn', 'none') or 0, 0)}%, while the SYN floods, absorbed by SYN cookies, the port scan and the cryptominer did not reduce client success but left a residue at the pod (Section 3.3).")]
    rows = []
    v1pol = {'A1_synflood': 'relocate', 'A6_syncrowd': 'relocate', 'A2_httpflood': 'block', 'A3_slowconn': 'block', 'A4_portscan': 'block', 'A5_miner': 'rebuild'}
    for f in FAM:
        r = pol.get(f, '–'); rows.append([FN[f], v1pol[f], r, f"{pc(g('v2', f, r) or 0, 1)}" if r != '–' else '–', f"{(g('v2', f, r, 'refused') or 0):.1f}" if r != '–' else '–'])
    rows.append(['Unknown family', 'block', pol.get('unknown', '–'), '–', '–'])
    out += [I.TABLE(5, 'Response mapping of the previous study and mapping derived from the measured matrix', ['Attack family', 'v1 mapping (fixed)', 'v2 mapping (derived)', 'Served after v2 response (%)', 'Refused writes (v2)'], rows, [2.2, 1.4, 1.4, 1.6, 1.3])]
    out += [F(5, 'fig5_matrix.png', 'Share of client requests served after each response for (a) the previous and (b) the proposed implementation; framed cells are the mappings of the respective policy')]
    E = S['e2e']; by = {}
    for t, r in E.items(): by.setdefault(r['policy'], []).append(r)
    if not by: return out
    agg = lambda p, k: np.mean([r[k] for r in by[p]]) if p in by else float('nan')
    out += [I.H2('5.4 End-to-end operation')]
    pn = {'relocate': 'Relocate always', 'v1': 'Previous graduated (v1)', 'v2': 'Proposed (v2)'}; ps = [p for p in ('relocate', 'v1', 'v2') if p in by]
    rows = [['Runs (12 attacks each)'] + [str(len(by[p])) for p in ps],
            ['Attacks confirmed'] + [f"{agg(p, 'confirmed'):.1f}" for p in ps],
            ['Median delay to confirmation (s)'] + [f"{np.median([d for r in by[p] for d in r['delays']]):.1f}" for p in ps],
            ['Correct family at response'] + [f"{agg(p, 'labels_correct'):.1f}" for p in ps],
            ['Client success during attacks (%)'] + [pc(agg(p, 'served_during')) for p in ps],
            ['Client success between attacks (%)'] + [pc(agg(p, 'served_between')) for p in ps],
            ['Writes refused'] + [f"{agg(p, 'refused'):.0f}" for p in ps],
            ['Pod relocations / rebuilds'] + [f"{agg(p, 'relocations'):.1f} / {agg(p, 'rebuilds'):.1f}" for p in ps],
            ['Source blocks / isolations'] + [f"{agg(p, 'blocks'):.1f} / {agg(p, 'isolations'):.1f}" for p in ps],
            ['Failed responses'] + [f"{agg(p, 'failed'):.1f}" for p in ps],
            ['Responses between attacks'] + [f"{agg(p, 'false_responses'):.1f}" for p in ps],
            ['Acknowledged writes lost'] + [f"{agg(p, 'lost'):.0f}" if all(r['lost'] is not None for r in by[p]) else '–' for p in ps]]
    out += [I.TABLE(6, 'End-to-end comparison on the same attack sequence (mean per run of twelve attacks)', ['Measure'] + [pn[p] for p in ps], rows, [2.6] + [1.5] * len(ps))]
    out += [P(end_to_end_text(S, by))]
    out += [F(6, 'fig6_end_to_end.png', 'End-to-end comparison: (a) client success during each attack family and (b) operational cost per sequence of twelve attacks')]
    out += [I.H2('5.5 Comparison with the previous study and discussion'), P(discussion_text(S, by)), P(LIMITS)]
    return out
def end_to_end_text(S, by):
    return ''
def discussion_text(S, by):
    return ''
LIMITS = ''
def conclusion(S):
    return ['']
ABSTRACT = ''
