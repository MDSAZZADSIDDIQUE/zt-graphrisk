# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_large.yaml`  (hash `556cc54f6be5`)
- Seed: `7`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\large_seed_07`

## Dataset (synthetic)

38073 events, 313 malicious (0.82%), 300 users. Temporal hold-out: 14841 events, 210 positives over 8.42 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported     | graph AUPRC=0.120 vs best baseline isolation_forest=0.085 (gain=+0.035).                                          |
| C2      | Propagation helps lateral spread | partial       | propagation AUPRC gain by type: ato=+0.123, token_theft=+0.268, insider=-0.001, lateral=+0.001; target='lateral'. |
| C3      | Temporal beats static            | not supported | temporal vs static: AUPRC gain=-0.004, AUROC gain=-0.022 (temporal 0.120/0.683, static 0.123/0.706).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.167 (lift 11.78x over prevalence 0.014); top-feature matches known signature in 94% of attacks.     |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.067, precision=0.875, false alerts/user-day=0.001.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.12  |   0.683 |       0.071 |          0.577 |                       0.004 |
| graph_no_prop    | graph      | False         |   0.091 |   0.715 |       0.076 |          0.333 |                       0.013 |
| graph_static     | graph      | False         |   0.123 |   0.706 |       0.024 |          1     |                       0     |
| rules            | rule       | False         |   0.069 |   0.576 |       0.029 |          0.75  |                       0.001 |
| isolation_forest | classic    | False         |   0.085 |   0.73  |       0.086 |          0.45  |                       0.009 |
| per_user_ae      | user       | False         |   0.027 |   0.712 |       0     |        nan     |                       0     |
| supervised       | supervised | True          |   0.127 |   0.801 |       0.105 |          0.216 |                       0.032 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.385 |         0.872 |     0.018 |     0.017 |
| graph_no_prop    | 0.262 |         0.604 |     0.019 |     0.016 |
| graph_static     | 0.399 |         0.902 |     0.019 |     0.013 |
| isolation_forest | 0.267 |         0.33  |     0.018 |     0.017 |
| per_user_ae      | 0.013 |         0.01  |     0.018 |     0.001 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.067, precision=0.875, false alerts/user-day=0.001 (threshold=0.042).

ECE=0.012. Time-to-detect: detection rate 0.4117647058823529, median 0.0 h (7/17 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |     14838 |           207 |      14631 |
| step_up    |         0 |             0 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         3 |             3 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000025450` user `USR0233` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (14%), impossible_travel (14%), new_geo_for_user (13%); risky neighbours: RES028=0.66, RES011=0.66, DEV0025=0.66
- `EVT000023769` user `USR0164` risk **1.000** [MALICIOUS/token_theft] -- top features: impossible_travel (12%), session_reuse (12%), new_device_for_user (11%); risky neighbours: RES036=0.69, DEV0262=0.67, DEV0154=0.67
- `EVT000031126` user `USR0012` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (12%), impossible_travel (12%), new_geo_for_user (11%); risky neighbours: DEV0104=0.66, DEV0273=0.64, RES008=0.64
- `EVT000037269` user `USR0061` risk **0.365** [MALICIOUS/ato] -- top features: impossible_travel (16%), new_geo_for_user (16%), new_device_for_user (15%); risky neighbours: DEV0015=0.68, DEV0114=0.67, USR0112=0.67
- `EVT000025987` user `USR0222` risk **0.311** [MALICIOUS/ato] -- top features: new_geo_for_user (13%), impossible_travel (13%), new_device_for_user (13%); risky neighbours: DEV-ATK-ato-834983=0.74, RES008=0.69, DEV0020=0.68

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