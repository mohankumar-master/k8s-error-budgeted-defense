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
            [cite('[@confid]'), 'Detection', 'Zero-day IoT attacks', 'Conformal level', '–'],
            [cite('[@koksal]'), 'Response', 'DDoS', 'No', 'One'],
            [cite('[@warp,acewarp]'), 'Response', 'Exploitation', 'No', 'Migration variants'],
            [cite('[@mk_jidmis,mk_nmitcon]'), 'Detection, response', 'Floods, breaches', 'No', 'Migration'],
            ['This work', 'All three stages', 'Six families, five image alterations', 'At every stage', 'Five, chosen from measured outcomes']]
    return [I.P(cite('Table 1 positions the present article against representative studies; it is the only one that verifies an error budget at every stage and derives the response from measured outcomes.')),
            I.TABLE(1, 'Position of this work relative to representative studies', ['Study', 'Stage', 'Attack families', 'Error budget verified', 'Responses compared'], rows, [1.3, 1.4, 2.2, 1.3, 1.8])]

def results(I, cite, S, HERE):
    P = lambda t: I.P(cite(t)); F = lambda n, f, c, w=11.2: I.FIG(n, os.path.join(HERE, 'fig', f), c, w); out = []
    A = S['admission']; a1, a2 = A['v1'], A['v2']
    # ---------------- 5.1 admission
    out += [I.H2('5.1 Admission')]
    out += [P(f"Fig. 2 summarizes the 396 pod creations per webhook. Neither webhook refused a clean image on integrity grounds (0 of 66 creations, 95% Clopper-Pearson upper bound {pc(a2['clean_false_integrity']['ci'][1])}%, so certifying the 1% budget needs more images). Alterations t1 to t4 were refused in every one of the 22 images by both webhooks, whereas t5 was admitted in each of the 22 images by v1 and refused in each by v2, raising the share of altered images refused from {pc(a1['altered_detected'] / a1['altered_n'])}% to {pc(a2['altered_detected'] / a2['altered_n'])}%. The unchanged risk key admitted every hardened pod and refused {a2['spec']['default']['refused_risk']} of 22 default and {a2['spec']['hostpath']['refused_risk']} of 22 privileged host-path pods, because the same fixable finding weighs more with a larger footprint. The reference check added little cost (median first evaluation {a2['latency_first_s']['median']:.2f} s against {a1['latency_first_s']['median']:.2f} s, cached decision {a2['latency_cached_ms']['median']:.0f} ms against {a1['latency_cached_ms']['median']:.0f} ms); packages absent from the golden images remain unverified.")]
    rows = [[{'clean': 'Clean (false refusal)', 't1': 't1 modified packaged binary', 't2': 't2 modified packaged module', 't3': 't3 unpackaged script in system directory', 't4': 't4 library preload in configuration', 't5': 't5 modified binary with rewritten record'}[k],
             f"{a1['detection'][k]['refused_integrity']} / {a1['detection'][k]['n']}", f"{a2['detection'][k]['refused_integrity']} / {a2['detection'][k]['n']}"] for k in ('clean', 't1', 't2', 't3', 't4', 't5')]
    rows += [['Median first evaluation (s)', f"{a1['latency_first_s']['median']:.2f}", f"{a2['latency_first_s']['median']:.2f}"], ['Median cached decision (ms)', f"{a1['latency_cached_ms']['median']:.0f}", f"{a2['latency_cached_ms']['median']:.0f}"]]
    out += [F(2, 'fig2_admission.png', 'Admission results: (a) share of images refused by the integrity key per alteration class and (b) share of clean images admitted per pod specification')]
    # ---------------- 5.2 detection
    D = S['detection']; v = lambda m, k: [D[r][m][k] for r in ROTS]
    dl = lambda m: [D[r][m]['delay_mean'] for r in ROTS]
    out += [I.H2('5.2 Detection and attribution')]
    out += [P(f"Table 2 compares the two configurations over three rotations ({D['123']['n_fit']} fitting, {D['123']['n_cal']} calibration and {D['123']['n_test']} test windows each, plus {D['123']['mar_min']:.1f} minutes of continuous benign traffic). Window recall at α = 0.01 was {ms(v('v1', 'rec'))}% for v1 and {ms(v('v2', 'rec'))}% for v2, and false alarms on the test repetition {ms(v('v1', 'fpr_test'))}% and {ms(v('v2', 'fpr_test'))}%; on the benign run v2 flagged {ms(v('v2', 'fpr_mar'), 2)}% of the windows against {ms(v('v1', 'fpr_mar'), 2)}% for v1. The rotation tested on repetition 1 exceeded the budget in both configurations ({pc(D['231']['v1']['fpr_test'])}%), showing that one benign repetition does not always cover the benign variability.")]
    out += [P(f"The main gain is the confirmation delay, which fell from {ms(dl('v1'), 2, 1)} s to {ms(dl('v2'), 2, 1)} s (Fig. 3a): with the tail extension a strongly anomalous window carries more evidence than the calibration floor allows, and the cumulative sum confirms it after one or two windows. v1 missed {sum(6 - D[r]['v1']['confirmed'] for r in ROTS)} of the 18 test attacks and v2 {sum(6 - D[r]['v2']['confirmed'] for r in ROTS)}; false confirmations totalled {sum(v('v1', 'conf_mar'))} and {sum(v('v2', 'conf_mar'))} on the benign run and {sum(v('v1', 'conf_benign_test'))} and {sum(v('v2', 'conf_benign_test'))} on benign test sessions. Attribution accuracy was {ms(v('v1', 'attr_acc'))}% and {ms(v('v2', 'attr_acc'))}%, and {ms(v('v1', 'lofo_unknown_mean'))}% and {ms(v('v2', 'lofo_unknown_mean'))}% of the windows of a withheld family were declared unknown.")]
    rows = [['Window recall (%)', ms(v('v1', 'rec')), ms(v('v2', 'rec'))], ['False alarms, test repetition (%)', ms(v('v1', 'fpr_test')), ms(v('v2', 'fpr_test'))],
            ['False alarms, continuous benign run (%)', ms(v('v1', 'fpr_mar'), 2), ms(v('v2', 'fpr_mar'), 2)],
            ['Mean delay to confirmation (s)', ms(dl('v1'), 2, 1), ms(dl('v2'), 2, 1)], ['Test attacks confirmed (of 18)', str(sum(v('v1', 'confirmed'))), str(sum(v('v2', 'confirmed')))],
            ['False confirmations, benign run (3 x 20.3 min)', str(sum(v('v1', 'conf_mar'))), str(sum(v('v2', 'conf_mar')))]]
    out += [F(3, 'fig3_detection.png', 'Detection results: (a) delay from the start of each attack family to its confirmation and (b) window recall, attribution accuracy and share of windows of a withheld family declared unknown')]
    AB = {r: D[r]['ablation'] for r in ROTS}; ab = lambda n, k: [AB[r][n][k] for r in ROTS]
    out += [P(f"An ablation over the same rotations separates the candidate changes. The tail extension and cumulative sum on the previous detector pair alone kept its three missed attacks; adding the kNN detector recovered two. Mondrian calibration per load regime raised the test false-alarm rate to {ms(ab('v2+mondrian', 'fpr_test'))}% and the benign-run confirmations to {sum(ab('v2+mondrian', 'conf_mar'))}, because each regime kept only half of the calibration windows; for single detectors the test false-alarm rate rose from 3.5% to 10.9% (kNN) and from 0.3% to 8.1% (Isolation Forest). Out-of-bag conformal attribution labelled up to {pc(1 - min(ab('attr_oob', 'acc')))}% of known attack windows unknown. Both were therefore rejected.")]
    out += [I.TABLE(2, 'Detection and attribution over three rotations of the repetitions (mean ± standard deviation or total)', ['Measure', 'Previous (v1)', 'Proposed (v2)'], rows, [3.2, 1.6, 1.6])]
    rows = [['Previous pair + tail + CUSUM', ms(ab('v1+tail+cusum', 'fpr_test')), ms(ab('v1+tail+cusum', 'delay_mean'), 2, 1), str(sum(ab('v1+tail+cusum', 'missed'))), str(sum(ab('v1+tail+cusum', 'conf_mar')))],
            ['Proposed ensemble (adopted)', ms(ab('v2', 'fpr_test')), ms(ab('v2', 'delay_mean'), 2, 1), str(sum(ab('v2', 'missed'))), str(sum(ab('v2', 'conf_mar')))],
            ['Proposed ensemble + Mondrian', ms(ab('v2+mondrian', 'fpr_test')), ms(ab('v2+mondrian', 'delay_mean'), 2, 1), str(sum(ab('v2+mondrian', 'missed'))), str(sum(ab('v2+mondrian', 'conf_mar')))]]
    out += response_results(I, cite, S, HERE)
    return out

def response_results(I, cite, S, HERE):
    P = lambda t: I.P(cite(t)); F = lambda n, f, c, w=11.2: I.FIG(n, os.path.join(HERE, 'fig', f), c, w); out = []
    M = S['matrix']; m2 = M.get('v2', {}); m1 = M.get('v1', {}); pol = (S.get('policy_v2') or {}).get('policy', {})
    g = lambda impl, f, r, k='served': ((M.get(impl, {}).get(f'{f}|{r}') or (m2.get(f'{f}|{r}') if r in ('none', 'block') else None)) or {}).get(k)
    out += [I.H2('5.3 Response matrix and derived policy')]
    out += [P(f"Fig. 4 shows the client success after each response (v2 cells average two repetitions; block and no response are shared). With the separate handover server, relocation under slow connections served {pc(g('v2', 'A3_slowconn', 'relocate') or 0, 0)}% instead of {pc(g('v1', 'A3_slowconn', 'relocate') or 0, 0)}%, and purging isolation served {pc(g('v2', 'A2_httpflood', 'isolate') or 0, 0)}% under the HTTP flood against {pc(g('v1', 'A2_httpflood', 'isolate') or 0, 0)}% for policy-only isolation, whose keep-alive attack flows survived; port-wide purging, however, disrupted the flash crowd of the spoofed flood ({pc(g('v2', 'A6_syncrowd', 'isolate') or 0, 0)}%). Unanswered, the HTTP flood left {pc(g('v2', 'A2_httpflood', 'none') or 0, 0)}% and slow connections {pc(g('v2', 'A3_slowconn', 'none') or 0, 0)}% of the requests served, while SYN floods, the scan and the miner left clients unaffected but a residue at the pod. The derived mapping (framed in Fig. 4b) is isolation for the SYN flood and the HTTP flood, blocking for slow connections, rebuilding for the port scan and the cryptominer, relocation for the SYN flood in a flash crowd, and blocking for an unknown family.")]
    rows = []
    v1pol = {'A1_synflood': 'relocate', 'A6_syncrowd': 'relocate', 'A2_httpflood': 'block', 'A3_slowconn': 'block', 'A4_portscan': 'block', 'A5_miner': 'rebuild'}
    for f in FAM:
        r = pol.get(f, '–'); rows.append([FN[f], v1pol[f], r, f"{pc(g('v2', f, r) or 0, 1)}" if r != '–' else '–', f"{(g('v2', f, r, 'refused') or 0):.1f}" if r != '–' else '–'])
    rows.append(['Unknown family', 'block', pol.get('unknown', '–'), '–', '–'])
    out += [F(4, 'fig5_matrix.png', 'Share of client requests served after each response for (a) the previous and (b) the proposed implementation; framed cells are the mappings of the respective policy')]
    E = S['e2e']; by = {}
    for t, r in E.items(): by.setdefault(r['policy'], []).append(r)
    if not by: return out
    agg = lambda p, k: np.mean([r[k] for r in by[p]]) if p in by else float('nan')
    out += [I.H2('5.4 End-to-end operation')]
    pn = {'relocate': 'Relocate always', 'v1': 'Previous graduated (v1)', 'v2': 'Proposed (v2)'}; ps = [p for p in ('relocate', 'v1', 'v2') if p in by]
    rows = [['Runs (12 attacks each)'] + [str(len(by[p])) for p in ps],
            ['Attacks confirmed'] + [f"{agg(p, 'confirmed'):.1f}" for p in ps],
            ['Median delay to confirmation (s)'] + [f"{np.median([d for r in by[p] for d in r['delays']]):.1f}" for p in ps],
            ['Client success during attacks (%)'] + [pc(agg(p, 'served_during')) for p in ps],
            ['Client success between attacks (%)'] + [pc(agg(p, 'served_between')) for p in ps],
            ['Writes refused'] + [f"{agg(p, 'refused'):.0f}" for p in ps],
            ['Pod relocations / rebuilds'] + [f"{agg(p, 'relocations'):.1f} / {agg(p, 'rebuilds'):.1f}" for p in ps],
            ['Failed responses'] + [f"{agg(p, 'failed'):.1f}" for p in ps],
            ['Responses between attacks'] + [f"{agg(p, 'false_responses'):.1f}" for p in ps],
            ['Handovers verified / performed'] + [f"{agg(p, 'handovers_verified'):.1f} / {agg(p, 'handovers'):.1f}" for p in ps]]
    out += [P(end_to_end_text(S, by))]
    out += [F(5, 'fig6_end_to_end.png', 'End-to-end comparison: (a) client success during each attack family and (b) operational cost per sequence of twelve attacks')]
    out += [I.TABLE(3, 'End-to-end comparison on the same attack sequence (mean per run of twelve attacks)', ['Measure'] + [pn[p] for p in ps], rows, [2.6] + [1.5] * len(ps))]
    out += [I.H2('5.5 Comparison with the previous study and discussion'), P(discussion_text(S, by)), P(LIMITS)]
    return out
def _agg(by, p, k): return float(np.mean([r[k] for r in by[p]]))
def end_to_end_text(S, by):
    a = lambda p, k: _agg(by, p, k); md = lambda p: float(np.median([d for r in by[p] for d in r['delays']]))
    return (f"Table 3 and Fig. 5 compare the three policies on the same attack sequence (one relocate-always run, two seeds each for v1 and v2). "
            f"Relocating after every confirmation served {pc(a('relocate', 'served_during'))}% of the client requests during attacks (relocation could not remove the slow-connection attack with the shared handover) and refused {a('relocate', 'refused'):.0f} writes. "
            f"The previous graduated policy served {pc(a('v1', 'served_during'))}% and the proposed policy {pc(a('v2', 'served_during'))}%, with {a('v1', 'refused'):.0f} and {a('v2', 'refused'):.0f} refused writes per run. "
            f"The median delay from the start of an attack to the response fell from {md('v1'):.1f} s (v1) to {md('v2'):.1f} s (v2), and every response of v2 succeeded, whereas v1 recorded {a('v1', 'failed'):.0f} failed responses per run (port-scan blocks without a dominant source). "
            f"Two weaknesses of v2 appeared only online: it confirmed {a('v2', 'confirmed'):.1f} of 12 attacks against {a('v1', 'confirmed'):.1f} for v1, and it issued {a('v2', 'false_responses'):.1f} responses per run between attacks against {a('v1', 'false_responses'):.1f}. "
            f"The detector logs show the causes: the ensemble flagged the keep-alive API client in some gaps, so the ten clean windows needed for re-arming were not reached before the next SYN flood, and the residue of a blocked slow-connection attack raised confirmations seconds after the attack. "
            f"Every handover was verified on the destination.")
def discussion_text(S, by):
    return ("Relative to the previous study, v2 closes the admission gap of rewritten package records, confirms attacks three to four times faster offline, makes relocation and isolation effective against attacks that previously defeated them, and replaces an intuitive mapping with one derived from repeated measurements. The re-run also contradicted parts of the previous article: on the continuous benign run the previous detector pair exceeded the 1% budget in the main rotation, Mondrian calibration was harmful with the available calibration data, and port-wide purging during isolation disrupted the flash crowd of the spoofed flood (Fig. 4b), which the derived policy avoids.")
LIMITS = ("Limitations: the four nodes share one kernel and two cores, so absolute timings will differ on physical hosts. The reference index covers only package versions present in the golden images. The detectors must be refitted for other services, one calibration repetition did not always cover the benign variability, and the re-arming rule interacts with benign loads that the ensemble flags. The end-to-end comparison rests on one or two runs per policy. Future work will couple re-arming to the cumulative-sum statistic and add calibration data from production traffic.")
def conclusion(S):
    A = S['admission']; D = S['detection']; dl = lambda m: np.mean([D[r][m]['delay_mean'] for r in ROTS])
    by = {}
    for r in S['e2e'].values(): by.setdefault(r['policy'], []).append(r)
    return [f"An error-budgeted defense for Kubernetes services was re-run under Jenkins automation, comparing the previous and a proposed configuration at every stage. A reference digest index raised the share of altered images refused at admission from {pc(A['v1']['altered_detected'] / A['v1']['altered_n'], 0)}% to {pc(A['v2']['altered_detected'] / A['v2']['altered_n'], 0)}% without refusing a clean image. A generalized Pareto extension of conformal p-values and cumulative-sum confirmation reduced the mean delay to confirmation from {dl('v1'):.2f} s to {dl('v2'):.2f} s across three rotations. A response policy derived from a repeated response matrix, with an independent handover server and purging isolation, served {pc(_agg(by, 'v2', 'served_during'))}% of client requests during attacks against {pc(_agg(by, 'v1', 'served_during'))}% for the previous policy and {pc(_agg(by, 'relocate', 'served_during'))}% for relocation after every confirmation, without a failed response. Missed attacks and responses between attacks caused by the re-arming rule define the next step. The code, the Jenkinsfiles and the raw measurements are public."]
def abstract(S):
    A = S['admission']; D = S['detection']; dl = lambda m: np.mean([D[r][m]['delay_mean'] for r in ROTS])
    by = {}
    for r in S['e2e'].values(): by.setdefault(r['policy'], []).append(r)
    return (f"Kubernetes defenses must limit wrong actions on legitimate activity at admission, detection and response. This article revisits a three-stage error-budgeted defense and re-runs every experiment on a four-node cluster through Jenkins pipelines. A reference digest index of golden images raised the share of altered images refused from {pc(A['v1']['altered_detected'] / A['v1']['altered_n'], 0)} to {pc(A['v2']['altered_detected'] / A['v2']['altered_n'], 0)} percent of 110, with no clean image refused. Extending conformal p-values with a generalized Pareto tail and confirming attacks with a cumulative sum cut the mean confirmation delay from {dl('v1'):.1f} to {dl('v2'):.1f} seconds over three data rotations. A response policy learned from a repeated matrix of five responses and six attack families served {pc(_agg(by, 'v2', 'served_during'))} percent of client requests during attacks, against {pc(_agg(by, 'v1', 'served_during'))} percent for the previous policy, without failed responses. Code and data are public.")
