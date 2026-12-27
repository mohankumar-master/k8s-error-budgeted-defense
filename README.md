# REVACOR: error-budgeted defense methodology for Kubernetes services

REVACOR = REference-Verified Admission, COnformal detection and Outcome-derived Response.

Code, Jenkins pipelines, raw measurements and analysis for the manuscript
*REVACOR: An Error-Budgeted Defense Methodology for Kubernetes Based on Reference-Verified Admission, Conformal Detection and Outcome-Derived Response*
(Mohan Kumar T G and Sanjay H A).

The study protects a stateful order service on a four-node k3s cluster (v1.31.4) at three stages and compares
REVACOR with a baseline, an earlier unpublished three-stage pipeline of the authors, on identical traffic, attacks and hardware.
In the code and data files the baseline carries the tag `v1` and REVACOR the tag `v2`.

| Stage | Baseline (`v1`) | REVACOR (`v2`) |
|---|---|---|
| Admission | Integrity key (layer replay against the image's own package records) + pod-spec risk key | + reference digest index of golden images (`admission/refindex.py`), which exposes rewritten package records |
| Detection | Conformal GMM + COPOD, Cauchy combination, 3 of 4 flagged windows | Conformal GMM + COPOD + kNN, generalized-Pareto tail below the calibration floor, CUSUM confirmation (`detection/models.py`) |
| Attribution | Random forest, unknown below 0.6 | Same forest trained on intensity-augmented windows; known family preferred, deferral of at most two windows |
| Response | Fixed mapping, handover on the request threads, policy-only isolation | Mapping derived from the measured response matrix (`response/derive_policy.py`), independent handover server (`app/shop.py`), isolation that purges established flows (`response/actions.py`) |

## Jenkins jobs

| Job | Jenkinsfile | What it runs |
|---|---|---|
| `ebd-admission` | `jenkins/admission.Jenkinsfile` | builds the 132-image set, the reference index, registers the webhook, 396 server-side dry runs through v1 and through v2 |
| `ebd-detection` | `jenkins/detection.Jenkinsfile` | deploys the service, starts the telemetry agent, records 14 session types x 3 repetitions and a 20-min benign run, evaluates v1 and v2 (three rotations + ablation) |
| `ebd-response-matrix` | `jenkins/matrix.Jenkinsfile` | every response against every attack family (v2: 2 repetitions, v1: isolate/relocate/rebuild), then derives the v2 policy |
| `ebd-end-to-end` | `jenkins/endtoend.Jenkinsfile` | the same twelve-attack sequence under `relocate`, `v1` or `v2` with online detection |
| `ebd-full` | `Jenkinsfile` | chains the four jobs and the analysis |

`jenkins/setup.py` creates the jobs (Pipeline from SCM); the API token is read from a file outside the repository.
The builds that produced the published data are listed in `results/raw/jenkins_builds.jsonl`.

## Results (from `results/summary.json`)

* Admission: altered images refused 88/110 (baseline) -> 110/110 (REVACOR); alteration t5 (binary + rewritten record) 0/22 -> 22/22; clean images refused on integrity grounds 0/66 in both.
* Detection (3 rotations): mean confirmation delay 3.14 s -> 0.84 s; test attacks confirmed 15/18 -> 17/18; benign-run false alarms 0.88% -> 0.47%. Mondrian calibration and out-of-bag conformal attribution were evaluated and rejected (ablation).
* Response matrix: relocation under slow connections 0% -> 100% served; isolation under HTTP flood 57% -> 100%; port-wide purging hurt the flash crowd of the spoofed flood (7%), which the derived policy avoids.
* End-to-end (12 attacks): client success during attacks 74.5% (relocate always), 91.8% (baseline), 98.4% (REVACOR); failed responses 2 / 2 / 0; median delay 3.1 / 3.0 / 1.6 s. REVACOR confirmed fewer attacks (9 vs 11) and issued more responses between attacks (5.5 vs 1.0) because of the re-arming rule; see the article.

## Layout

```
app/          order service (hash-chained log, separate handover server) and deployment manifest
admission/    image set, evidence extraction, reference index, validating webhook, dry-run driver
telemetry/    per-pod node agent and window features
workload/     benign client, SYN flood generator (C), slow-connection attack, labelled sessions
detection/    detectors, conformal p-values, GPD tail, CUSUM, attribution, offline evaluation
response/     responses, migration controller, response matrix, policy derivation, end-to-end pipeline
analysis/     summaries and figures
results/      summary.json and raw/ (telemetry, client logs, admission decisions, matrix and end-to-end records)
paper/        manuscript builder (IJIES template) and figures
data_ref/     vulnerability data used by the admission webhook (Ubuntu, NVD, PyPA, CISA KEV)
```

Reproduce the analysis: `python3 analysis/analyse.py && python3 analysis/figures.py` (set `EBD_DATA=results/raw`).
