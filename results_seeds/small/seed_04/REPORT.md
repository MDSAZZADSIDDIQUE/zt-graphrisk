# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_small.yaml`  (hash `3c0dfb09b9bc`)
- Seed: `4`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\small_seed_04`

## Dataset (synthetic)

2211 events, 70 malicious (3.17%), 60 users. Temporal hold-out: 948 events, 47 positives over 2.77 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | not supported | graph AUPRC=0.434 vs best baseline isolation_forest=0.503 (gain=-0.070).                                          |
| C2      | Propagation helps lateral spread | partial       | propagation AUPRC gain by type: ato=+0.074, token_theft=+0.083, insider=-0.006, lateral=-0.012; target='lateral'. |
| C3      | Temporal beats static            | not supported | temporal vs static: AUPRC gain=-0.087, AUROC gain=-0.076 (temporal 0.434/0.819, static 0.520/0.896).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.404 (lift 8.15x over prevalence 0.050); top-feature matches known signature in 83% of attacks.      |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.319, precision=0.500, false alerts/user-day=0.090.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.434 |   0.819 |       0.064 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.414 |   0.846 |       0.064 |          1     |                       0     |
| graph_static     | graph      | False         |   0.52  |   0.896 |       0.064 |          1     |                       0     |
| rules            | rule       | False         |   0.308 |   0.781 |       0.064 |          1     |                       0     |
| isolation_forest | classic    | False         |   0.503 |   0.865 |       0.34  |          0.889 |                       0.012 |
| per_user_ae      | user       | False         |   0.097 |   0.741 |       0.617 |          0.1   |                       1.569 |
| supervised       | supervised | True          |   0.461 |   0.898 |       0.319 |          0.577 |                       0.066 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.471 |         1     |     0.035 |     0.067 |
| graph_no_prop    | 0.397 |         0.917 |     0.041 |     0.079 |
| graph_static     | 0.491 |         1     |     0.06  |     0.242 |
| isolation_forest | 0.782 |         0.889 |     0.043 |     0.125 |
| per_user_ae      | 0.033 |         0.03  |     0.037 |     0.012 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.319, precision=0.500, false alerts/user-day=0.090 (threshold=0.042).

ECE=0.039. Time-to-detect: detection rate 0.5, median 0.0 h (4/8 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |       945 |            44 |        901 |
| step_up    |         0 |             0 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         3 |             3 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000002071` user `USR0012` risk **1.000** [MALICIOUS/token_theft] -- top features: session_reuse (13%), auth_token (13%), new_geo_for_user (13%); risky neighbours: DEV0021=0.70, APP01=0.68, RES002=0.66
- `EVT000001472` user `USR0048` risk **1.000** [MALICIOUS/token_theft] -- top features: auth_token (14%), session_reuse (13%), new_geo_for_user (13%); risky neighbours: APP01=0.70, DEV0067=0.70, RES008=0.69
- `EVT000001852` user `USR0020` risk **1.000** [MALICIOUS/ato] -- top features: new_geo_for_user (15%), impossible_travel (14%), new_device_for_user (12%); risky neighbours: DEV0055=0.71, DEV0049=0.66, RES002=0.66
- `EVT000001858` user `USR0020` risk **0.089** [MALICIOUS/ato] -- top features: result_fail (19%), auth_password (14%), hour_sin (13%); risky neighbours: RES008=0.73, APP09=0.69, USR0018=0.64
- `EVT000001856` user `USR0039` risk **0.089** [benign/none] -- top features: new_geo_for_user (28%), impossible_travel (23%), auth_password (20%); risky neighbours: DEV-ATK-ato-317939=0.74, RES008=0.73, USR0035=0.66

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