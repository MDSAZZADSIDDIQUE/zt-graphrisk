# ZT-GraphRisk -- Experiment Report

- Config: `configs\scale_small.yaml`  (hash `3c0dfb09b9bc`)
- Seed: `5`  |  Device: `cuda:0`  |  torch `2.6.0+cu124` (cuda 12.4)
- Run dir: `runs_seeds\small_seed_05`

## Dataset (synthetic)

2140 events, 80 malicious (3.74%), 60 users. Temporal hold-out: 914 events, 53 positives over 2.65 days.

## Research claim verdicts

| claim   | title                            | status        | detail                                                                                                            |
|:--------|:---------------------------------|:--------------|:------------------------------------------------------------------------------------------------------------------|
| C1      | Graph beats user-level           | not supported | graph AUPRC=0.356 vs best baseline isolation_forest=0.420 (gain=-0.064).                                          |
| C2      | Propagation helps lateral spread | supported     | propagation AUPRC gain by type: ato=+0.040, token_theft=+0.050, insider=-0.003, lateral=+0.095; target='lateral'. |
| C3      | Temporal beats static            | partial       | temporal vs static: AUPRC gain=+0.041, AUROC gain=-0.028 (temporal 0.356/0.739, static 0.316/0.767).              |
| C4      | Explanations localize attacks    | supported     | precision@k=0.415 (lift 7.16x over prevalence 0.058); top-feature matches known signature in 77% of attacks.      |
| C5      | Policy is operable               | partial       | at <= 1.0 false alerts/user-day: recall=0.208, precision=0.786, false alerts/user-day=0.019.                      |

## Detection comparison (temporal hold-out)

| method           | family     | uses_labels   |   AUPRC |   AUROC |   recall@op |   precision@op |   false_alerts_per_user_day |
|:-----------------|:-----------|:--------------|--------:|--------:|------------:|---------------:|----------------------------:|
| graph_full       | graph      | False         |   0.356 |   0.739 |       0.019 |          1     |                       0     |
| graph_no_prop    | graph      | False         |   0.326 |   0.767 |       0.019 |          0.5   |                       0.006 |
| graph_static     | graph      | False         |   0.316 |   0.767 |       0.019 |          1     |                       0     |
| rules            | rule       | False         |   0.149 |   0.585 |       0.019 |          0.5   |                       0.006 |
| isolation_forest | classic    | False         |   0.42  |   0.828 |       0.245 |          0.867 |                       0.013 |
| per_user_ae      | user       | False         |   0.066 |   0.572 |       0     |        nan     |                       0     |
| supervised       | supervised | True          |   0.549 |   0.883 |       0.321 |          0.85  |                       0.019 |

_Ranking metrics use the uncalibrated fused score; `uses_labels` marks the supervised upper-bound probe._


## Per-attack-type AUPRC

| method           |   ato |   token_theft |   insider |   lateral |
|:-----------------|------:|--------------:|----------:|----------:|
| graph_full       | 0.344 |         0.806 |     0.037 |     0.535 |
| graph_no_prop    | 0.304 |         0.756 |     0.04  |     0.441 |
| graph_static     | 0.347 |         0.806 |     0.044 |     0.364 |
| isolation_forest | 0.585 |         0.694 |     0.051 |     0.613 |
| per_user_ae      | 0.032 |         0.011 |     0.03  |     0.014 |

## Zero-trust policy (calibrated risk)

Best operating point within 1.0 false alerts/user-day: recall=0.208, precision=0.786, false alerts/user-day=0.019 (threshold=0.042).

ECE=0.048. Time-to-detect: detection rate 0.625, median 0.0 h (5/8 campaigns).

| action     |   n_total |   n_malicious |   n_benign |
|:-----------|----------:|--------------:|-----------:|
| allow      |       913 |            52 |        861 |
| step_up    |         0 |             0 |          0 |
| restrict   |         0 |             0 |          0 |
| block      |         0 |             0 |          0 |
| quarantine |         1 |             1 |          0 |

## Explanation examples (top-risk hold-out events)

- `EVT000001758` user `USR0027` risk **0.982** [MALICIOUS/token_theft] -- top features: impossible_travel (13%), session_reuse (13%), new_geo_for_user (13%); risky neighbours: DEV0038=0.66, USR0052=0.64, RES011=0.63
- `EVT000001763` user `USR0027` risk **0.091** [MALICIOUS/token_theft] -- top features: session_reuse (21%), auth_token (20%), auth_mfa (12%); risky neighbours: APP03=0.74, RES000=0.71, DEV0047=0.70
- `EVT000001688` user `USR0034` risk **0.091** [benign/none] -- top features: impossible_travel (24%), new_geo_for_user (19%), auth_mfa (14%); risky neighbours: RES014=0.62, APP00=0.62, APP05=0.60
- `EVT000001800` user `USR0019` risk **0.067** [MALICIOUS/lateral] -- top features: hour_sin (34%), auth_token (22%), new_resource_for_user (20%); risky neighbours: RES000=0.73, APP01=0.73, RES005=0.72
- `EVT000001313` user `USR0003` risk **0.067** [MALICIOUS/ato] -- top features: new_device_for_user (19%), auth_token (17%), new_app_for_device (14%); risky neighbours: DEV0022=0.59, DEV0068=0.59, RES005=0.59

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