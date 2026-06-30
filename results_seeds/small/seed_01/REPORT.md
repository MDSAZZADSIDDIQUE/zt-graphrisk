# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_small.yaml`  (hash `3c0dfb09b9bc`)
- Seed: `1`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\small_seed_01`

## Dataset (synthetic)

2191 events, 70 malicious (3.19%), 60 users. Temporal hold-out: 949 events, 53 positives over 2.79 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | not supported | graph AUPRC=0.451 vs best baseline isolation_forest=0.540 (gain=-0.089).                                          |
| C2      | Propagation helps lateral spread | partial       | propagation AUPRC gain by type: ato=+0.089, token_theft=-0.046, insider=-0.006, lateral=-0.013; target='lateral'. |
| C3      | Temporal beats static            | not supported | temporal vs static: AUPRC gain=+0.008, AUROC gain=+0.003 (temporal 0.451/0.807, static 0.443/0.804).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.453 (lift 8.11x over prevalence 0.056); top-feature matches known signature in 72% of attacks.      |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.075, precision=0.800, false alerts/user-day=0.006.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.451 |   0.807 |       0.057 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.445 |   0.85  |       0.075 |          0.8   |                       0.006 |
| graph_static     | graph      | False         |   0.443 |   0.804 |       0.057 |          1     |                       0     |
| rules            | rule       | False         |   0.246 |   0.734 |       0.075 |          0.8   |                       0.006 |
| isolation_forest | classic    | False         |   0.54  |   0.902 |       0.208 |          0.846 |                       0.012 |
| per_user_ae      | user       | False         |   0.111 |   0.74  |       0.642 |          0.12  |                       1.489 |
| supervised       | supervised | True          |   0.531 |   0.875 |       0.264 |          0.933 |                       0.006 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.79  |         0.804 |     0.062 |     0.028 |
| graph_no_prop    | 0.701 |         0.85  |     0.069 |     0.041 |
| graph_static     | 0.746 |         0.804 |     0.069 |     0.023 |
| isolation_forest | 0.656 |         0.525 |     0.083 |     0.387 |
| per_user_ae      | 0.06  |         0.016 |     0.051 |     0.011 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.075, precision=0.800, false alerts/user-day=0.006 (threshold=0.042).

ECE=0.049. Time-to-detect: detection rate 0.4444444444444444, median 0.0 h (4/9 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |       946 |            50 |        896 |
| step_up    |         0 |             0 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         3 |             3 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000001604` user `USR0046` risk **1.000** [MALICIOUS/ato] -- top features: impossible_travel (14%), auth_token (14%), new_device_for_user (12%); risky neighbours: RES007=0.72, DEV0071=0.70, USR0034=0.68
- `EVT000001786` user `USR0054` risk **1.000** [MALICIOUS/token_theft] -- top features: impossible_travel (14%), auth_token (14%), session_reuse (13%); risky neighbours: USR0039=0.68, RES006=0.68, APP05=0.67
- `EVT000001428` user `USR0035` risk **1.000** [MALICIOUS/ato] -- top features: impossible_travel (16%), new_device_for_user (13%), new_geo_for_user (12%); risky neighbours: DEV0055=0.65, RES019=0.64, DEV0032=0.64
- `EVT000002028` user `USR0013` risk **0.100** [MALICIOUS/ato] -- top features: new_device_for_user (16%), new_geo_for_user (15%), geo_dist_home (14%); risky neighbours: DEV0056=0.66, RES006=0.65, DEV0011=0.63
- `EVT000001855` user `USR0029` risk **0.089** [benign/none] -- top features: impossible_travel (20%), auth_password (15%), new_geo_for_user (15%); risky neighbours: DEV-ATK-tok-563392=0.81, RES007=0.75, USR0039=0.68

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