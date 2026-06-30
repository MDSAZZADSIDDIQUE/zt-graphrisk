# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_small.yaml`  (hash `3c0dfb09b9bc`)
- Seed: `3`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\small_seed_03`

## Dataset (synthetic)

2184 events, 63 malicious (2.88%), 60 users. Temporal hold-out: 962 events, 41 positives over 2.81 days.

## Research claim verdicts

| claim   | title                            | status    | detail                                                                                                            |
|:--------|:---------------------------------|:----------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | supported | graph AUPRC=0.330 vs best baseline isolation_forest=0.304 (gain=+0.027).                                          |
| C2      | Propagation helps lateral spread | partial   | propagation AUPRC gain by type: ato=+0.186, token_theft=+0.000, insider=+0.002, lateral=-0.002; target='lateral'. |
| C3      | Temporal beats static            | supported | temporal vs static: AUPRC gain=+0.030, AUROC gain=+0.028 (temporal 0.330/0.818, static 0.301/0.790).              |
| C4      | Explanations localize attacks    | supported | precision@k=0.268 (lift 6.30x over prevalence 0.043); top-feature matches known signature in 83% of attacks.      |
| C5      | Policy is operable               | partial   | at <= 1.0 false alerts/user-day: recall=0.195, precision=0.500, false alerts/user-day=0.047.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.33  |   0.818 |       0.049 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.298 |   0.82  |       0.073 |          1     |                       0     |
| graph_static     | graph      | False         |   0.301 |   0.79  |       0.049 |          1     |                       0     |
| rules            | rule       | False         |   0.192 |   0.677 |       0.073 |          1     |                       0     |
| isolation_forest | classic    | False         |   0.304 |   0.828 |       0.122 |          0.833 |                       0.006 |
| per_user_ae      | user       | False         |   0.093 |   0.762 |       0     |        nan     |                       0     |
| supervised       | supervised | True          |   0.428 |   0.857 |       0.268 |          0.688 |                       0.03  |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.537 |         1     |     0.042 |     0.052 |
| graph_no_prop    | 0.351 |         1     |     0.04  |     0.055 |
| graph_static     | 0.501 |         1     |     0.033 |     0.043 |
| isolation_forest | 0.475 |         0.777 |     0.037 |     0.076 |
| per_user_ae      | 0.027 |         0.022 |     0.051 |     0.013 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.195, precision=0.500, false alerts/user-day=0.047 (threshold=0.042).

ECE=0.038. Time-to-detect: detection rate 0.2857142857142857, median 0.0 h (2/7 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |       961 |            40 |        921 |
| step_up    |         0 |             0 |          0 |
| restrict   |         1 |             1 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         0 |             0 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000002063` user `USR0057` risk **0.744** [MALICIOUS/token_theft] -- top features: session_reuse (17%), impossible_travel (17%), new_device_for_user (12%); risky neighbours: RES003=0.71, RES014=0.66, DEV0076=0.65
- `EVT000002073` user `USR0057` risk **0.113** [MALICIOUS/token_theft] -- top features: session_reuse (25%), auth_token (19%), new_resource_for_user (15%); risky neighbours: APP02=0.72, RES003=0.71, RES004=0.70
- `EVT000002071` user `USR0057` risk **0.113** [MALICIOUS/token_theft] -- top features: impossible_travel (19%), session_reuse (19%), auth_token (14%); risky neighbours: RES004=0.70, RES014=0.66, DEV0076=0.65
- `EVT000001660` user `USR0031` risk **0.113** [MALICIOUS/ato] -- top features: new_geo_for_user (13%), auth_token (12%), result_fail (11%); risky neighbours: DEV0044=0.67, DEV0035=0.66, DEV0052=0.64
- `EVT000002075` user `USR0057` risk **0.113** [MALICIOUS/token_theft] -- top features: session_reuse (26%), auth_token (18%), new_resource_for_user (15%); risky neighbours: APP02=0.72, RES003=0.71, RES004=0.70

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