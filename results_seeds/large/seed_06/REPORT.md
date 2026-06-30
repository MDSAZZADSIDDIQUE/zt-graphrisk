# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_large.yaml`  (hash `556cc54f6be5`)
- Seed: `6`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\large_seed_06`

## Dataset (synthetic)

38586 events, 358 malicious (0.93%), 300 users. Temporal hold-out: 15088 events, 249 positives over 8.3 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported     | graph AUPRC=0.146 vs best baseline isolation_forest=0.125 (gain=+0.021).                                          |
| C2      | Propagation helps lateral spread | supported     | propagation AUPRC gain by type: ato=+0.202, token_theft=+0.250, insider=-0.005, lateral=+0.010; target='lateral'. |
| C3      | Temporal beats static            | not supported | temporal vs static: AUPRC gain=+0.006, AUROC gain=-0.018 (temporal 0.146/0.690, static 0.140/0.708).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.197 (lift 11.92x over prevalence 0.017); top-feature matches known signature in 92% of attacks.     |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.060, precision=0.833, false alerts/user-day=0.001.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.146 |   0.69  |       0.044 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.118 |   0.741 |       0.06  |          0.652 |                       0.003 |
| graph_static     | graph      | False         |   0.14  |   0.708 |       0.06  |          0.625 |                       0.004 |
| rules            | rule       | False         |   0.07  |   0.591 |       0.024 |          1     |                       0     |
| isolation_forest | classic    | False         |   0.125 |   0.748 |       0.116 |          0.63  |                       0.007 |
| per_user_ae      | user       | False         |   0.025 |   0.648 |       0     |        nan     |                       0     |
| supervised       | supervised | True          |   0.221 |   0.844 |       0.197 |          0.318 |                       0.042 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.506 |         1     |     0.019 |     0.056 |
| graph_no_prop    | 0.305 |         0.75  |     0.024 |     0.045 |
| graph_static     | 0.465 |         1     |     0.022 |     0.036 |
| isolation_forest | 0.449 |         0.348 |     0.02  |     0.05  |
| per_user_ae      | 0.024 |         0.008 |     0.014 |     0.003 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.060, precision=0.833, false alerts/user-day=0.001 (threshold=0.042).

ECE=0.014. Time-to-detect: detection rate 0.35, median 0.0 h (7/20 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |     15082 |           243 |      14839 |
| step_up    |         1 |             1 |          0 |
| restrict   |         3 |             3 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         2 |             2 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000028009` user `USR0139` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (11%), new_geo_for_user (11%), new_device_for_user (11%); risky neighbours: DEV-ATK-ato-038315=0.76, RES026=0.73, DEV0214=0.70
- `EVT000037824` user `USR0102` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (12%), session_reuse (12%), new_device_for_user (12%); risky neighbours: DEV0165=0.70, DEV0247=0.68, USR0235=0.68
- `EVT000028538` user `USR0183` risk **0.600** [MALICIOUS/ato] -- top features: new_geo_for_user (12%), new_device_for_user (12%), impossible_travel (11%); risky neighbours: DEV-ATK-tok-490051=0.81, USR0139=0.80, RES029=0.74
- `EVT000024753` user `USR0010` risk **0.600** [MALICIOUS/ato] -- top features: new_geo_for_user (16%), new_device_for_user (16%), impossible_travel (16%); risky neighbours: DEV0070=0.67, USR0167=0.66, DEV0352=0.66
- `EVT000033915` user `USR0244` risk **0.600** [MALICIOUS/ato] -- top features: new_geo_for_user (13%), new_device_for_user (13%), impossible_travel (13%); risky neighbours: DEV0349=0.71, DEV0329=0.68, RES007=0.68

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