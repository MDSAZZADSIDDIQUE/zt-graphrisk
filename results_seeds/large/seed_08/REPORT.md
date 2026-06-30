# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_large.yaml`  (hash `556cc54f6be5`)
- Seed: `8`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\large_seed_08`

## Dataset (synthetic)

38276 events, 319 malicious (0.83%), 300 users. Temporal hold-out: 15895 events, 244 positives over 8.5 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported     | graph AUPRC=0.161 vs best baseline isolation_forest=0.112 (gain=+0.049).                                          |
| C2      | Propagation helps lateral spread | partial       | propagation AUPRC gain by type: ato=+0.153, token_theft=+0.194, insider=-0.002, lateral=+0.002; target='lateral'. |
| C3      | Temporal beats static            | not supported | temporal vs static: AUPRC gain=-0.004, AUROC gain=-0.033 (temporal 0.161/0.721, static 0.165/0.754).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.205 (lift 13.35x over prevalence 0.015); top-feature matches known signature in 93% of attacks.     |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.086, precision=0.840, false alerts/user-day=0.002.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.161 |   0.721 |       0.086 |          0.808 |                       0.002 |
| graph_no_prop    | graph      | False         |   0.127 |   0.763 |       0.09  |          0.5   |                       0.009 |
| graph_static     | graph      | False         |   0.165 |   0.754 |       0.033 |          1     |                       0     |
| rules            | rule       | False         |   0.09  |   0.582 |       0.033 |          1     |                       0     |
| isolation_forest | classic    | False         |   0.112 |   0.779 |       0.102 |          0.595 |                       0.007 |
| per_user_ae      | user       | False         |   0.029 |   0.718 |       0.168 |          0.035 |                       0.444 |
| supervised       | supervised | True          |   0.3   |   0.95  |       0.221 |          0.295 |                       0.051 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.433 |         0.978 |     0.017 |     0.04  |
| graph_no_prop    | 0.28  |         0.784 |     0.02  |     0.038 |
| graph_static     | 0.434 |         0.972 |     0.02  |     0.043 |
| isolation_forest | 0.304 |         0.364 |     0.019 |     0.019 |
| per_user_ae      | 0.019 |         0.014 |     0.017 |     0.002 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.086, precision=0.840, false alerts/user-day=0.002 (threshold=0.042).

ECE=0.014. Time-to-detect: detection rate 0.4090909090909091, median 0.0 h (9/22 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |     15889 |           238 |      15651 |
| step_up    |         1 |             1 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         5 |             5 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000025934` user `USR0201` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (11%), impossible_travel (11%), new_geo_for_user (11%); risky neighbours: APP08=0.74, RES005=0.71, DEV0300=0.69
- `EVT000026286` user `USR0273` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (11%), impossible_travel (11%), new_geo_for_user (11%); risky neighbours: RES030=0.75, RES005=0.71, USR0245=0.69
- `EVT000031146` user `USR0130` risk **1.000** [MALICIOUS/token_theft] -- top features: impossible_travel (14%), session_reuse (13%), new_device_for_user (13%); risky neighbours: DEV0209=0.71, USR0168=0.67, RES033=0.67
- `EVT000036257` user `USR0166` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (13%), session_reuse (13%), new_device_for_user (12%); risky neighbours: RES008=0.69, DEV0257=0.67, DEV0013=0.66
- `EVT000033688` user `USR0112` risk **1.000** [MALICIOUS/ato] -- top features: impossible_travel (12%), new_geo_for_user (12%), new_device_for_user (12%); risky neighbours: DEV0180=0.69, RES016=0.68, DEV0022=0.68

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