# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_large.yaml`  (hash `556cc54f6be5`)
- Seed: `4`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\large_seed_04`

## Dataset (synthetic)

37992 events, 302 malicious (0.79%), 300 users. Temporal hold-out: 14746 events, 240 positives over 8.28 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported     | graph AUPRC=0.221 vs best baseline isolation_forest=0.211 (gain=+0.010).                                          |
| C2      | Propagation helps lateral spread | partial       | propagation AUPRC gain by type: ato=+0.175, token_theft=+0.231, insider=-0.000, lateral=-0.002; target='lateral'. |
| C3      | Temporal beats static            | not supported | temporal vs static: AUPRC gain=-0.004, AUROC gain=-0.011 (temporal 0.221/0.778, static 0.225/0.788).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.263 (lift 16.13x over prevalence 0.016); top-feature matches known signature in 89% of attacks.     |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.037, precision=1.000, false alerts/user-day=0.000.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.221 |   0.778 |       0.038 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.175 |   0.798 |       0.05  |          0.667 |                       0.002 |
| graph_static     | graph      | False         |   0.225 |   0.788 |       0.088 |          0.913 |                       0.001 |
| rules            | rule       | False         |   0.102 |   0.577 |       0.038 |          0.9   |                       0     |
| isolation_forest | classic    | False         |   0.211 |   0.806 |       0.158 |          0.809 |                       0.004 |
| per_user_ae      | user       | False         |   0.044 |   0.791 |       0     |        nan     |                       0     |
| supervised       | supervised | True          |   0.497 |   0.977 |       0.479 |          0.569 |                       0.035 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.537 |         0.938 |     0.021 |     0.067 |
| graph_no_prop    | 0.363 |         0.706 |     0.021 |     0.069 |
| graph_static     | 0.551 |         0.938 |     0.021 |     0.072 |
| isolation_forest | 0.703 |         0.655 |     0.019 |     0.037 |
| per_user_ae      | 0.032 |         0.013 |     0.02  |     0.005 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.037, precision=1.000, false alerts/user-day=0.000 (threshold=0.042).

ECE=0.015. Time-to-detect: detection rate 0.28, median 0.0 h (7/25 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |     14741 |           235 |      14506 |
| step_up    |         0 |             0 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         5 |             5 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000024719` user `USR0155` risk **1.000** [MALICIOUS/ato] -- top features: new_geo_for_user (12%), new_device_for_user (12%), impossible_travel (11%); risky neighbours: DEV-ATK-ato-234501=0.77, RES036=0.73, DEV0238=0.69
- `EVT000034540` user `USR0092` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (12%), impossible_travel (11%), new_device_for_user (11%); risky neighbours: USR0059=0.65, DEV0361=0.64, RES035=0.64
- `EVT000024522` user `USR0150` risk **1.000** [MALICIOUS/ato] -- top features: new_geo_for_user (14%), new_device_for_user (14%), impossible_travel (13%); risky neighbours: DEV-ATK-ato-175996=0.77, RES007=0.71, DEV0232=0.69
- `EVT000032794` user `USR0009` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (12%), new_device_for_user (12%), impossible_travel (12%); risky neighbours: APP14=0.65, RES029=0.63, APP17=0.62
- `EVT000029835` user `USR0259` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (12%), new_device_for_user (11%), impossible_travel (11%); risky neighbours: DEV0324=0.67, DEV0394=0.67, DEV0241=0.67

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