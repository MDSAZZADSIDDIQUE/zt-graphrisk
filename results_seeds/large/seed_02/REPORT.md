# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_large.yaml`  (hash `556cc54f6be5`)
- Seed: `2`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\large_seed_02`

## Dataset (synthetic)

38480 events, 336 malicious (0.87%), 300 users. Temporal hold-out: 14779 events, 222 positives over 8.29 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported     | graph AUPRC=0.140 vs best baseline isolation_forest=0.104 (gain=+0.036).                                          |
| C2      | Propagation helps lateral spread | partial       | propagation AUPRC gain by type: ato=-0.035, token_theft=+0.348, insider=-0.001, lateral=-0.018; target='lateral'. |
| C3      | Temporal beats static            | not supported | temporal vs static: AUPRC gain=-0.004, AUROC gain=-0.013 (temporal 0.140/0.755, static 0.144/0.768).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.162 (lift 10.80x over prevalence 0.015); top-feature matches known signature in 97% of attacks.     |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.171, precision=0.142, false alerts/user-day=0.092.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.14  |   0.755 |       0.077 |          0.739 |                       0.002 |
| graph_no_prop    | graph      | False         |   0.118 |   0.778 |       0.077 |          0.378 |                       0.011 |
| graph_static     | graph      | False         |   0.144 |   0.768 |       0.018 |          1     |                       0     |
| rules            | rule       | False         |   0.063 |   0.58  |       0.018 |          1     |                       0     |
| isolation_forest | classic    | False         |   0.104 |   0.763 |       0.086 |          0.5   |                       0.008 |
| per_user_ae      | user       | False         |   0.03  |   0.754 |       0     |        nan     |                       0     |
| supervised       | supervised | True          |   0.254 |   0.961 |       0.239 |          0.299 |                       0.05  |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.323 |         0.969 |     0.024 |     0.05  |
| graph_no_prop    | 0.358 |         0.62  |     0.025 |     0.067 |
| graph_static     | 0.323 |         0.967 |     0.025 |     0.054 |
| isolation_forest | 0.212 |         0.338 |     0.02  |     0.079 |
| per_user_ae      | 0.01  |         0.016 |     0.02  |     0.003 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.171, precision=0.142, false alerts/user-day=0.092 (threshold=0.042).

ECE=0.013. Time-to-detect: detection rate 0.6, median 0.0 h (12/20 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |     14775 |           218 |      14557 |
| step_up    |         0 |             0 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         4 |             4 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000023810` user `USR0258` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (11%), new_device_for_user (11%), new_geo_for_user (11%); risky neighbours: DEV0360=0.70, DEV0385=0.67, DEV0082=0.66
- `EVT000031523` user `USR0056` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (11%), new_device_for_user (11%), session_reuse (11%); risky neighbours: DEV0077=0.72, USR0245=0.72, USR0037=0.72
- `EVT000026297` user `USR0255` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (12%), new_device_for_user (12%), session_reuse (12%); risky neighbours: DEV0356=0.71, DEV0087=0.67, DEV0001=0.67
- `EVT000030266` user `USR0227` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (12%), new_device_for_user (12%), session_reuse (12%); risky neighbours: DEV0331=0.69, USR0115=0.68, DEV0173=0.67
- `EVT000031554` user `USR0056` risk **0.074** [MALICIOUS/token_theft] -- top features: session_reuse (20%), new_resource_for_user (17%), auth_token (17%); risky neighbours: RES013=0.76, APP00=0.74, DEV0101=0.69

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