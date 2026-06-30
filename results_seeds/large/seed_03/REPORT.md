# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_large.yaml`  (hash `556cc54f6be5`)
- Seed: `3`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\large_seed_03`

## Dataset (synthetic)

38061 events, 323 malicious (0.85%), 300 users. Temporal hold-out: 14812 events, 225 positives over 8.33 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported     | graph AUPRC=0.141 vs best baseline isolation_forest=0.114 (gain=+0.027).                                          |
| C2      | Propagation helps lateral spread | partial       | propagation AUPRC gain by type: ato=+0.154, token_theft=+0.131, insider=-0.002, lateral=-0.002; target='lateral'. |
| C3      | Temporal beats static            | not supported | temporal vs static: AUPRC gain=-0.002, AUROC gain=+0.008 (temporal 0.141/0.736, static 0.144/0.728).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.191 (lift 12.58x over prevalence 0.015); top-feature matches known signature in 88% of attacks.     |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.062, precision=0.824, false alerts/user-day=0.001.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.141 |   0.736 |       0.076 |          0.515 |                       0.006 |
| graph_no_prop    | graph      | False         |   0.11  |   0.773 |       0.076 |          0.333 |                       0.014 |
| graph_static     | graph      | False         |   0.144 |   0.728 |       0.031 |          0.875 |                       0     |
| rules            | rule       | False         |   0.072 |   0.532 |       0.036 |          0.727 |                       0.001 |
| isolation_forest | classic    | False         |   0.114 |   0.775 |       0.142 |          0.457 |                       0.015 |
| per_user_ae      | user       | False         |   0.037 |   0.769 |       0     |        nan     |                       0     |
| supervised       | supervised | True          |   0.458 |   0.979 |       0.316 |          0.47  |                       0.032 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.393 |         0.869 |     0.019 |     0.006 |
| graph_no_prop    | 0.24  |         0.738 |     0.021 |     0.008 |
| graph_static     | 0.406 |         0.869 |     0.018 |     0.007 |
| isolation_forest | 0.344 |         0.145 |     0.019 |     0.008 |
| per_user_ae      | 0.036 |         0.007 |     0.02  |     0.001 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.062, precision=0.824, false alerts/user-day=0.001 (threshold=0.042).

ECE=0.013. Time-to-detect: detection rate 0.42857142857142855, median 0.0 h (9/21 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |     14806 |           219 |      14587 |
| step_up    |         0 |             0 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         6 |             6 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000031535` user `USR0228` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (11%), new_device_for_user (11%), new_geo_for_user (11%); risky neighbours: USR0034=0.83, DEV-ATK-ato-671851=0.77, APP14=0.75
- `EVT000031267` user `USR0034` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (15%), impossible_travel (15%), auth_token (14%); risky neighbours: USR0228=0.81, RES015=0.76, APP06=0.75
- `EVT000031258` user `USR0034` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (11%), new_device_for_user (11%), impossible_travel (11%); risky neighbours: DEV-ATK-ato-671851=0.77, RES047=0.76, DEV0074=0.72
- `EVT000036586` user `USR0111` risk **1.000** [MALICIOUS/ato] -- top features: new_device_for_user (12%), new_geo_for_user (12%), impossible_travel (12%); risky neighbours: USR0171=0.71, USR0065=0.67, DEV0180=0.67
- `EVT000028598` user `USR0220` risk **1.000** [MALICIOUS/ato] -- top features: new_geo_for_user (11%), new_device_for_user (11%), impossible_travel (11%); risky neighbours: USR0259=0.69, DEV0326=0.68, APP03=0.68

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