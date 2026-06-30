# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_small.yaml`  (hash `3c0dfb09b9bc`)
- Seed: `7`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\small_seed_07`

## Dataset (synthetic)

2179 events, 66 malicious (3.03%), 60 users. Temporal hold-out: 896 events, 37 positives over 2.61 days.

## Research claim verdicts

| claim   | title                            | status    | detail                                                                                                            |
|:--------|:---------------------------------|:----------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported | graph AUPRC=0.419 vs best baseline isolation_forest=0.325 (gain=+0.094).                                          |
| C2      | Propagation helps lateral spread | supported | propagation AUPRC gain by type: ato=+0.110, token_theft=+0.000, insider=-0.000, lateral=+0.075; target='lateral'. |
| C3      | Temporal beats static            | supported | temporal vs static: AUPRC gain=+0.050, AUROC gain=+0.022 (temporal 0.419/0.767, static 0.369/0.745).              |
| C4      | Explanations localize attacks    | supported | precision@k=0.432 (lift 10.47x over prevalence 0.041); top-feature matches known signature in 89% of attacks.     |
| C5      | Policy is operable               | partial   | at <= 1.0 false alerts/user-day: recall=0.297, precision=0.733, false alerts/user-day=0.026.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.419 |   0.767 |       0.027 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.391 |   0.786 |       0.054 |          1     |                       0     |
| graph_static     | graph      | False         |   0.369 |   0.745 |       0.027 |          1     |                       0     |
| rules            | rule       | False         |   0.197 |   0.591 |       0.054 |          1     |                       0     |
| isolation_forest | classic    | False         |   0.325 |   0.83  |       0.135 |          0.625 |                       0.019 |
| per_user_ae      | user       | False         |   0.087 |   0.755 |       0.676 |          0.092 |                       1.586 |
| supervised       | supervised | True          |   0.442 |   0.946 |       0.378 |          0.5   |                       0.09  |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.61  |         1     |     0.029 |     0.552 |
| graph_no_prop    | 0.5   |         1     |     0.029 |     0.477 |
| graph_static     | 0.554 |         1     |     0.035 |     0.27  |
| isolation_forest | 0.529 |         1     |     0.036 |     0.187 |
| per_user_ae      | 0.012 |         0.016 |     0.044 |     0.023 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.297, precision=0.733, false alerts/user-day=0.026 (threshold=0.042).

ECE=0.037. Time-to-detect: detection rate 0.42857142857142855, median 0.0 h (3/7 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |       895 |            36 |        859 |
| step_up    |         0 |             0 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         1 |             1 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000001616` user `USR0050` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (13%), impossible_travel (12%), new_device_for_user (12%); risky neighbours: DEV0073=0.67, RES004=0.65, RES011=0.63
- `EVT000002024` user `USR0039` risk **0.160** [MALICIOUS/ato] -- top features: new_geo_for_user (14%), new_device_for_user (13%), result_fail (12%); risky neighbours: DEV0055=0.65, DEV0006=0.64, RES012=0.61
- `EVT000001624` user `USR0050` risk **0.160** [MALICIOUS/token_theft] -- top features: auth_token (21%), session_reuse (21%), new_resource_for_user (17%); risky neighbours: RES019=0.81, APP05=0.71, DEV0073=0.67
- `EVT000001620` user `USR0050` risk **0.160** [MALICIOUS/token_theft] -- top features: auth_token (23%), session_reuse (23%), geo_dist_home (16%); risky neighbours: APP05=0.71, DEV0073=0.67, RES004=0.65
- `EVT000001619` user `USR0050` risk **0.160** [MALICIOUS/token_theft] -- top features: auth_token (22%), session_reuse (21%), new_resource_for_user (16%); risky neighbours: RES019=0.81, APP05=0.71, DEV0073=0.67

## Figures

- `figures/pr_curves.pdf`
- `figures/roc_curves.pdf`
- `figures/per_type_auprc.pdf`
- `figures/reliability.pdf`
- `figures/policy_frontier.pdf`

## Reproducibility

```json
{
  "python": "3.13.9",
  "platform": "Windows-11-10.0.26200-SP0",
  "machine": "AMD64",
  "numpy": "2.3.5",
  "pandas": "2.3.3",
  "scikit-learn": "1.7.2",
  "scipy": "1.16.3",
  "networkx": "3.5",
  "matplotlib": "3.10.6",
  "torch": "2.6.0+cu124",
  "PyYAML": "6.0.3",
  "torch_cuda_build": "12.4",
  "cuda_available": true,
  "gpu_name": "NVIDIA GeForce GTX 1650",
  "gpu_total_gb": 4.29,
  "device_used": "cuda:0"
}
```