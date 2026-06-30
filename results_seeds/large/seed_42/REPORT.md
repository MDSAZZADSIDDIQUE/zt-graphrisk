# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_large.yaml`  (hash `556cc54f6be5`)
- Seed: `42`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\large_seed_42`

## Dataset (synthetic)

38205 events, 278 malicious (0.73%), 300 users. Temporal hold-out: 14608 events, 209 positives over 8.3 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported     | graph AUPRC=0.187 vs best baseline isolation_forest=0.132 (gain=+0.055).                                          |
| C2      | Propagation helps lateral spread | partial       | propagation AUPRC gain by type: ato=+0.072, token_theft=+0.267, insider=-0.002, lateral=-0.003; target='lateral'. |
| C3      | Temporal beats static            | not supported | temporal vs static: AUPRC gain=+0.004, AUROC gain=-0.005 (temporal 0.187/0.765, static 0.182/0.770).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.268 (lift 18.73x over prevalence 0.014); top-feature matches known signature in 94% of attacks.     |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.038, precision=1.000, false alerts/user-day=0.000.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.187 |   0.765 |       0.043 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.153 |   0.774 |       0.043 |          0.9   |                       0     |
| graph_static     | graph      | False         |   0.182 |   0.77  |       0.043 |          1     |                       0     |
| rules            | rule       | False         |   0.099 |   0.611 |       0.043 |          0.9   |                       0     |
| isolation_forest | classic    | False         |   0.132 |   0.773 |       0.072 |          0.652 |                       0.003 |
| per_user_ae      | user       | False         |   0.032 |   0.734 |       0.182 |          0.038 |                       0.383 |
| supervised       | supervised | True          |   0.35  |   0.969 |       0.316 |          0.4   |                       0.04  |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.387 |         0.917 |     0.019 |     0.07  |
| graph_no_prop    | 0.315 |         0.65  |     0.021 |     0.073 |
| graph_static     | 0.38  |         0.917 |     0.019 |     0.059 |
| isolation_forest | 0.328 |         0.471 |     0.016 |     0.027 |
| per_user_ae      | 0.016 |         0.013 |     0.017 |     0.004 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.038, precision=1.000, false alerts/user-day=0.000 (threshold=0.042).

ECE=0.013. Time-to-detect: detection rate 0.34782608695652173, median 0.0 h (8/23 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |     14604 |           205 |      14399 |
| step_up    |         1 |             1 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         3 |             3 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000029706` user `USR0074` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (12%), new_geo_for_user (11%), new_device_for_user (11%); risky neighbours: USR0175=0.77, DEV0269=0.74, APP08=0.73
- `EVT000033486` user `USR0115` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (12%), new_device_for_user (12%), new_geo_for_user (11%); risky neighbours: USR0166=0.76, RES023=0.73, DEV0170=0.69
- `EVT000027271` user `USR0257` risk **0.975** [MALICIOUS/token_theft] -- top features: session_reuse (12%), new_geo_for_user (11%), new_device_for_user (11%); risky neighbours: DEV0357=0.70, DEV0097=0.68, DEV0370=0.67
- `EVT000029531` user `USR0191` risk **0.436** [MALICIOUS/token_theft] -- top features: session_reuse (14%), new_geo_for_user (12%), new_device_for_user (12%); risky neighbours: DEV-ATK-tok-328010=0.82, RES011=0.76, APP05=0.74
- `EVT000030167` user `USR0175` risk **0.340** [MALICIOUS/token_theft] -- top features: session_reuse (14%), new_device_for_user (13%), impossible_travel (12%); risky neighbours: USR0074=0.80, APP05=0.74, DEV0269=0.74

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