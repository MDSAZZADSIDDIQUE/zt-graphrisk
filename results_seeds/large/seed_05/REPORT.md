# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_large.yaml`  (hash `556cc54f6be5`)
- Seed: `5`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\large_seed_05`

## Dataset (synthetic)

38649 events, 303 malicious (0.78%), 300 users. Temporal hold-out: 14879 events, 215 positives over 8.27 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported     | graph AUPRC=0.125 vs best baseline isolation_forest=0.100 (gain=+0.025).                                          |
| C2      | Propagation helps lateral spread | partial       | propagation AUPRC gain by type: ato=+0.155, token_theft=+0.183, insider=-0.002, lateral=-0.030; target='lateral'. |
| C3      | Temporal beats static            | not supported | temporal vs static: AUPRC gain=-0.013, AUROC gain=-0.013 (temporal 0.125/0.784, static 0.139/0.797).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.200 (lift 13.84x over prevalence 0.014); top-feature matches known signature in 92% of attacks.     |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.065, precision=0.389, false alerts/user-day=0.009.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.125 |   0.784 |       0.028 |          0.75  |                       0.001 |
| graph_no_prop    | graph      | False         |   0.113 |   0.778 |       0.028 |          0.429 |                       0.003 |
| graph_static     | graph      | False         |   0.139 |   0.797 |       0.037 |          0.727 |                       0.001 |
| rules            | rule       | False         |   0.061 |   0.643 |       0.028 |          0.75  |                       0.001 |
| isolation_forest | classic    | False         |   0.1   |   0.758 |       0.079 |          0.425 |                       0.009 |
| per_user_ae      | user       | False         |   0.035 |   0.762 |       0     |        nan     |                       0     |
| supervised       | supervised | True          |   0.356 |   0.955 |       0.247 |          0.421 |                       0.029 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.43  |         0.817 |     0.023 |     0.05  |
| graph_no_prop    | 0.275 |         0.633 |     0.025 |     0.08  |
| graph_static     | 0.425 |         0.817 |     0.027 |     0.061 |
| isolation_forest | 0.317 |         0.182 |     0.017 |     0.072 |
| per_user_ae      | 0.019 |         0.004 |     0.022 |     0.005 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.065, precision=0.389, false alerts/user-day=0.009 (threshold=0.042).

ECE=0.013. Time-to-detect: detection rate 0.2857142857142857, median 0.0 h (6/21 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |     14873 |           209 |      14664 |
| step_up    |         0 |             0 |          0 |
| restrict   |         4 |             4 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         2 |             2 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000036196` user `USR0108` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (12%), new_device_for_user (12%), session_reuse (12%); risky neighbours: RES026=0.73, RES041=0.68, DEV0198=0.66
- `EVT000037199` user `USR0197` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (12%), session_reuse (11%), impossible_travel (11%); risky neighbours: APP17=0.70, DEV0282=0.66, DEV0346=0.66
- `EVT000037077` user `USR0064` risk **0.687** [MALICIOUS/ato] -- top features: new_geo_for_user (13%), impossible_travel (12%), auth_token (12%); risky neighbours: DEV-ATK-tok-783809=0.83, RES003=0.74, DEV0055=0.67
- `EVT000036059` user `USR0056` risk **0.680** [MALICIOUS/ato] -- top features: new_geo_for_user (13%), new_device_for_user (12%), impossible_travel (12%); risky neighbours: APP06=0.75, DEV0111=0.69, USR0125=0.67
- `EVT000032060` user `USR0263` risk **0.600** [MALICIOUS/ato] -- top features: new_geo_for_user (12%), new_device_for_user (12%), impossible_travel (11%); risky neighbours: DEV0376=0.71, USR0151=0.68, USR0290=0.67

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