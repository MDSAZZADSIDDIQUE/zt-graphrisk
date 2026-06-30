# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_small.yaml`  (hash `3c0dfb09b9bc`)
- Seed: `8`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\small_seed_08`

## Dataset (synthetic)

2130 events, 61 malicious (2.86%), 60 users. Temporal hold-out: 882 events, 43 positives over 2.62 days.

## Research claim verdicts

| claim   | title                            | status    | detail                                                                                                            |
|:--------|:---------------------------------|:----------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported | graph AUPRC=0.321 vs best baseline isolation_forest=0.294 (gain=+0.027).                                          |
| C2      | Propagation helps lateral spread | supported | propagation AUPRC gain by type: ato=+0.143, token_theft=+0.167, insider=+0.022, lateral=+0.013; target='lateral'. |
| C3      | Temporal beats static            | supported | temporal vs static: AUPRC gain=+0.034, AUROC gain=+0.028 (temporal 0.321/0.855, static 0.286/0.826).              |
| C4      | Explanations localize attacks    | supported | precision@k=0.279 (lift 5.72x over prevalence 0.049); top-feature matches known signature in 86% of attacks.      |
| C5      | Policy is operable               | partial   | at <= 1.0 false alerts/user-day: recall=0.116, precision=0.625, false alerts/user-day=0.019.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.321 |   0.855 |       0.047 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.263 |   0.81  |       0.047 |          1     |                       0     |
| graph_static     | graph      | False         |   0.286 |   0.826 |       0.047 |          1     |                       0     |
| rules            | rule       | False         |   0.144 |   0.545 |       0.047 |          1     |                       0     |
| isolation_forest | classic    | False         |   0.294 |   0.832 |       0.14  |          0.75  |                       0.013 |
| per_user_ae      | user       | False         |   0.071 |   0.615 |       0.419 |          0.077 |                       1.38  |
| supervised       | supervised | True          |   0.284 |   0.893 |       0.116 |          0.294 |                       0.076 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.587 |         1     |     0.079 |     0.147 |
| graph_no_prop    | 0.444 |         0.833 |     0.058 |     0.134 |
| graph_static     | 0.528 |         1     |     0.063 |     0.132 |
| isolation_forest | 1     |         1     |     0.053 |     0.13  |
| per_user_ae      | 0.014 |         0.014 |     0.03  |     0.028 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.116, precision=0.625, false alerts/user-day=0.019 (threshold=0.042).

ECE=0.044. Time-to-detect: detection rate 0.375, median 0.0 h (3/8 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |       881 |            42 |        839 |
| step_up    |         0 |             0 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         1 |             1 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000001387` user `USR0033` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (14%), session_reuse (14%), auth_token (13%); risky neighbours: RES014=0.67, DEV0043=0.66, RES011=0.66
- `EVT000001557` user `USR0046` risk **0.119** [MALICIOUS/ato] -- top features: geo_dist_prev (17%), new_geo_for_user (16%), impossible_travel (13%); risky neighbours: USR0019=0.64, DEV0059=0.64, DEV0051=0.63
- `EVT000002045` user `USR0020` risk **0.113** [benign/none] -- top features: hour_sin (36%), impossible_travel (25%), geo_dist_prev (11%); risky neighbours: APP10=0.65, RES019=0.64, RES000=0.63
- `EVT000001404` user `USR0033` risk **0.113** [benign/none] -- top features: impossible_travel (28%), auth_token (27%), geo_dist_prev (24%); risky neighbours: DEV-ATK-tok-934273=0.81, RES000=0.76, APP00=0.73
- `EVT000001391` user `USR0033` risk **0.113** [MALICIOUS/token_theft] -- top features: session_reuse (24%), auth_token (23%), geo_dist_home (14%); risky neighbours: RES000=0.76, APP00=0.73, DEV0043=0.66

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