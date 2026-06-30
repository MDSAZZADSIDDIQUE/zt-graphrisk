# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_large.yaml`  (hash `556cc54f6be5`)
- Seed: `1`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\large_seed_01`

## Dataset (synthetic)

37993 events, 279 malicious (0.73%), 300 users. Temporal hold-out: 14842 events, 207 positives over 8.32 days.

## Research claim verdicts

| claim   | title                            | status    | detail                                                                                                            |
|:--------|:---------------------------------|:----------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported | graph AUPRC=0.213 vs best baseline isolation_forest=0.170 (gain=+0.043).                                          |
| C2      | Propagation helps lateral spread | partial   | propagation AUPRC gain by type: ato=+0.183, token_theft=+0.155, insider=+0.003, lateral=-0.005; target='lateral'. |
| C3      | Temporal beats static            | partial   | temporal vs static: AUPRC gain=-0.009, AUROC gain=+0.029 (temporal 0.213/0.807, static 0.222/0.779).              |
| C4      | Explanations localize attacks    | supported | precision@k=0.256 (lift 18.36x over prevalence 0.014); top-feature matches known signature in 92% of attacks.     |
| C5      | Policy is operable               | partial   | at <= 1.0 false alerts/user-day: recall=0.087, precision=0.900, false alerts/user-day=0.001.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.213 |   0.807 |       0.039 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.171 |   0.802 |       0.043 |          0.9   |                       0     |
| graph_static     | graph      | False         |   0.222 |   0.779 |       0.039 |          1     |                       0     |
| rules            | rule       | False         |   0.11  |   0.611 |       0.043 |          0.9   |                       0     |
| isolation_forest | classic    | False         |   0.17  |   0.815 |       0.13  |          0.659 |                       0.006 |
| per_user_ae      | user       | False         |   0.046 |   0.793 |       0     |        nan     |                       0     |
| supervised       | supervised | True          |   0.509 |   0.951 |       0.478 |          0.454 |                       0.048 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.506 |         0.921 |     0.028 |     0.047 |
| graph_no_prop    | 0.323 |         0.767 |     0.026 |     0.051 |
| graph_static     | 0.531 |         0.939 |     0.026 |     0.078 |
| isolation_forest | 0.463 |         0.336 |     0.02  |     0.078 |
| per_user_ae      | 0.027 |         0.013 |     0.025 |     0.002 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.087, precision=0.900, false alerts/user-day=0.001 (threshold=0.042).

ECE=0.012. Time-to-detect: detection rate 0.43478260869565216, median 0.0 h (10/23 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |     14836 |           201 |      14635 |
| step_up    |         0 |             0 |          0 |
| restrict   |         2 |             2 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         4 |             4 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000026228` user `USR0128` risk **1.000** [MALICIOUS/token_theft] -- top features: impossible_travel (13%), session_reuse (13%), new_geo_for_user (13%); risky neighbours: APP08=0.69, DEV0379=0.68, DEV0297=0.68
- `EVT000034712` user `USR0275` risk **1.000** [MALICIOUS/token_theft] -- top features: impossible_travel (12%), new_geo_for_user (12%), session_reuse (12%); risky neighbours: DEV-ATK-tok-709689=0.82, USR0299=0.80, RES004=0.74
- `EVT000034380` user `USR0299` risk **1.000** [MALICIOUS/token_theft] -- top features: new_geo_for_user (13%), session_reuse (12%), impossible_travel (12%); risky neighbours: DEV-ATK-tok-487350=0.84, RES034=0.78, APP09=0.74
- `EVT000034647` user `USR0180` risk **0.991** [MALICIOUS/token_theft] -- top features: session_reuse (13%), impossible_travel (13%), new_geo_for_user (13%); risky neighbours: RES034=0.78, RES004=0.74, RES005=0.69
- `EVT000027739` user `USR0216` risk **0.667** [MALICIOUS/ato] -- top features: impossible_travel (12%), new_geo_for_user (12%), new_device_for_user (11%); risky neighbours: DEV0168=0.74, RES030=0.67, DEV0150=0.66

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