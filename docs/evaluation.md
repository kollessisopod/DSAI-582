# Controlled evaluation

The December 2026 controlled live study used **10 scenarios x 4 configurations**
(40 investigation runs). These are repeated conditions, not 40 independent incidents.

| Configuration | Exact diagnosis | Macro F1 | Median report time |
|---|---:|---:|---:|
| Base Qwen + CLI and logs | 8/10 | 0.7188 | 15.18 s |
| QLoRA Qwen + CLI and logs | 8/10 | 0.7188 | 15.63 s |
| QLoRA Qwen + CLI only | 9/10 | 0.8413 | 9.19 s |
| QLoRA Qwen + no tools | 1/10 | 0.0625 | 0.26 s |

The matched base-vs-tuned full-log comparison did **not** show a fine-tuning gain.
The 90% CLI-only result changes tool availability and must not be attributed to
tuning alone. The disabled-DHCP case was missed in some configurations. Evidence
IDs were structurally audited, but not given a human semantic correctness score.

Source data: `evaluation/metrics/`, `evaluation/EVALUATION_FINDINGS.md`.
Images: `evaluation/figures/`.

`evaluation/sample_reports/` contains **privacy-reduced, selected fields** from
controlled runs, not the full archived reports; no raw cloud telemetry is shipped.
