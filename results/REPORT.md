# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_small.yaml`  (hash `3c0dfb09b9bc`)
- Seed: `42`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs\20260623-195048-3c0dfb09b9bc`

## Dataset (synthetic)

2163 events, 72 malicious (3.33%), 60 users. Temporal hold-out: 967 events, 46 positives over 2.62 days.

## Research claim verdicts

| claim   | title                            | status    | detail                                                                                                            |
|:--------|:---------------------------------|:----------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported | graph AUPRC=0.495 vs best baseline isolation_forest=0.359 (gain=+0.136).                                          |
| C2      | Propagation helps lateral spread | supported | propagation AUPRC gain by type: ato=+0.064, token_theft=+0.282, insider=-0.008, lateral=+0.054; target='lateral'. |
| C3      | Temporal beats static            | supported | temporal vs static: AUPRC gain=+0.072, AUROC gain=+0.054 (temporal 0.495/0.927, static 0.423/0.873).              |
| C4      | Explanations localize attacks    | supported | precision@k=0.500 (lift 10.51x over prevalence 0.048); top-feature matches known signature in 85% of attacks.     |
| C5      | Policy is operable               | supported | at <= 1.0 false alerts/user-day: recall=0.630, precision=0.392, false alerts/user-day=0.286.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.495 |   0.927 |       0.043 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.455 |   0.911 |       0.065 |          1     |                       0     |
| graph_static     | graph      | False         |   0.423 |   0.873 |       0.043 |          1     |                       0     |
| rules            | rule       | False         |   0.274 |   0.818 |       0.065 |          0.75  |                       0.006 |
| isolation_forest | classic    | False         |   0.359 |   0.858 |       0.174 |          0.615 |                       0.032 |
| per_user_ae      | user       | False         |   0.083 |   0.72  |       0.565 |          0.082 |                       1.851 |
| supervised       | supervised | True          |   0.66  |   0.938 |       0.391 |          1     |                       0     |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.541 |         0.893 |     0.186 |     0.114 |
| graph_no_prop    | 0.477 |         0.611 |     0.194 |     0.061 |
| graph_static     | 0.538 |         0.95  |     0.094 |     0.176 |
| isolation_forest | 0.585 |         0.339 |     0.079 |     0.073 |
| per_user_ae      | 0.033 |         0.014 |     0.042 |     0.008 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.630, precision=0.392, false alerts/user-day=0.286 (threshold=0.042).

ECE=0.038. Time-to-detect: detection rate 1.0, median 0.0 h (7/7 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |       966 |            45 |        921 |
| step_up    |         0 |             0 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         1 |             1 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000001570` user `USR0031` risk **0.980** [MALICIOUS/token_theft] -- top features: impossible_travel (14%), auth_token (13%), new_device_for_user (13%); risky neighbours: RES005=0.68, DEV0048=0.67, RES000=0.65
- `EVT000001930` user `USR0051` risk **0.310** [MALICIOUS/ato] -- top features: impossible_travel (15%), auth_token (13%), new_device_for_user (12%); risky neighbours: DEV0018=0.65, DEV0040=0.63, USR0014=0.62
- `EVT000001529` user `USR0001` risk **0.096** [benign/none] -- top features: result_fail (29%), auth_password (27%), hour_sin (22%); risky neighbours: USR0031=0.77, APP00=0.71, APP07=0.68
- `EVT000001221` user `USR0058` risk **0.096** [MALICIOUS/ato] -- top features: result_fail (13%), geo_dist_prev (12%), geo_dist_home (11%); risky neighbours: RES013=0.63, APP04=0.60, RES007=0.59
- `EVT000001804` user `USR0006` risk **0.096** [benign/none] -- top features: auth_password (32%), hour_sin (29%), result_fail (26%); risky neighbours: RES015=0.65, RES014=0.64, DEV0025=0.64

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