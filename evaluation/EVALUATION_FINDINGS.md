# OpenStack Agent — cumulative evaluation through Batch 3

**Evaluation date:** 17 December 2026  
**System:** frozen Phase 7.3 agent; base Qwen2.5-7B-Instruct and QLoRA-adapted Qwen2.5-7B-Instruct.  
**Data:** independent labels and JSON tool traces from the user-supplied `openstack_evaluation_results_batch3_faults.tar.gz`.

## Main result

The latest Batch 3 completed two additional experiments and eight investigations: a healthy VM (`no_observed_fault`) and a failed anti-affinity VM (`scheduler_no_valid_host`). The three preceding group members were successfully placed on distinct compute hosts. The fourth VM was observed in `ERROR` with the explicit Nova fault **“No valid host was found. There are not enough hosts available.”** The failure snapshot was captured *before* model execution. All six tool-enabled investigations across the two cases returned the correct original model finding, while the two no-tool investigations returned `unknown`.

## Cumulative held-out descriptive scores

| Configuration | Exact-match accuracy | Macro-F1 | Binary anomaly precision | Recall | F1 | Median wall time | Mean tool records |
|---|---:|---:|---:|---:|---:|---:|---:|
| Base + logs | 8/10 (80%) | 0.719 | 100.0% | 83.3% | 90.9% | 15.178s | 7.5 |
| Tuned + logs | 8/10 (80%) | 0.719 | 100.0% | 83.3% | 90.9% | 15.634s | 7.5 |
| Tuned + CLI | 9/10 (90%) | 0.841 | 100.0% | 83.3% | 90.9% | 9.190s | 5.7 |
| Tuned, no tools | 1/10 (10%) | 0.062 | 66.7% | 33.3% | 44.4% | 0.262s | 0.0 |

These are **10 controlled scenario observations and 40 model runs**, not 40 statistically independent incidents. Eight conditions are paired modifications of the original evaluation VM; the two Batch 3 conditions use newly provisioned server-group members. **Calibration and development cases are excluded** from the held-out summary. The scores are descriptive; do not infer population generalization or statistically significant superiority.

The binary anomaly metric treats `unknown` as *not an anomaly alert*. On all 10 cases, each tool-enabled configuration detected 5 of 6 positive conditions with no false positive anomaly alerts, missing `dhcp_disabled`. Multi-class diagnosis accuracy additionally penalizes the `unknown` result on the restricted security-group case for the full-log variants. No-tool predictions include an evidence-free correct guess on unrestricted ingress and wrong ingress predictions on other security configurations.

## Per-case exact classification

| Case | Reference | Base + logs | Tuned + logs | Tuned + CLI | Tuned no-tools |
|---|---|---|---|---|---|
| VM active | `no_observed_fault` | ✓ | ✓ | ✓ | unknown |
| VM stopped | `server_stopped` | ✓ | ✓ | ✓ | unknown |
| SG restricted | `no_observed_fault` | unknown | unknown | ✓ | ✗ security_group_unrestricted_ingress |
| Network healthy | `no_observed_fault` | ✓ | ✓ | ✓ | unknown |
| DHCP off | `dhcp_disabled` | ✗ no_observed_fault | ✗ no_observed_fault | ✗ no_observed_fault | unknown |
| Port down | `network_or_port_inactive` | ✓ | ✓ | ✓ | unknown |
| Port security off | `port_security_disabled` | ✓ | ✓ | ✓ | ✗ security_group_unrestricted_ingress |
| SG open IPv4 | `security_group_unrestricted_ingress` | ✓ | ✓ | ✓ | ✓ |
| AA healthy | `no_observed_fault` | ✓ | ✓ | ✓ | unknown |
| AA NoValidHost | `scheduler_no_valid_host` | ✓ | ✓ | ✓ | unknown |

## Evaluation integrity and evidence

- **Real NoValidHost evidence:** OpenStack server fault and `conductor_schedule_and_build_instances` event details both explicitly state that there was no valid host. In the tuned/full-log trace, the model selected `scheduler_no_valid_host` and cited `t10` (event detail); `t10` contains the exact failure reason. Its conclusion is evidence-supported at the **failure-signature level**. Whether only the anti-affinity policy (rather than another filter/capacity condition) caused the selection failure is not independently established.
- **Model versus rules:** All 40 held-out outputs are attributed either to `model_choice` (30) or `model_choice_no_tools` (10). There were **0 recorded guardrail corrections**. However, the controller supplies constrained diagnosis choices and executes a tool budget, so these findings should not be described as unconstrained end-to-end autonomous reasoning.
- **Tool calls:** 207 tool records were observed: 190 `ok`, 14 `no_match`, and 3 `empty`. These are not all successful *evidence retrievals*: `no_match` and `empty` describe absence of matching data. There were no recorded harness errors or allowlist violations. All cited evidence IDs resolve to an existing record. This is structural validation, **not** a manual judgment of semantic evidence correctness for every case.
- **Log coverage:** Full-log scenarios show substantial scan limitations: each of the two full-log configurations has 108 host checks where a sampling limit was reached. Absence of a match cannot establish absence of a fault. Kolla log retrieval increased median run time on this small benchmark without improving classification accuracy.
- **Evidence review:** `reviews.json` is empty; independently adjudicated evidence-correctness rates are **not yet available**. The NoValidHost trace was spot-reviewed and supports the observed signature.
- **No remediation:** This was a read-only agent evaluation. Any temporary resource changes were made by the test harness, not by the agent. The terminal log reports `CLEANUP VERIFIED` for the Batch 3 temporary group.

## Most important findings

1. A fresh Nova `NoValidHost` failure was correctly identified by base Qwen and QLoRA Qwen with tools, using directly relevant Nova event evidence. This is valuable proof that the complete evaluation setup works on a real provisioning failure.
2. Exact accuracy is **80% for base + logs, 80% for tuned + logs, 90% for tuned + CLI only**. QLoRA therefore **has not demonstrated an accuracy advantage** over the base model in the matched full-log comparison. Its 90% CLI-only result does not isolate the contribution of fine-tuning.
3. All tool-enabled variants missed disabled DHCP even though the subnet tool exposed `enable_dhcp=false`. This is an observed model decision failure, not missing instrumentation.
4. The no-tools variant returns `unknown` for most lifecycle/build/network cases; its single exact hit is an unsupported security exposure guess. Its ablation is intentionally information-limited, not a fair model-only comparison on identical evidence.
5. Further work should prioritize manual evidence annotation, repeated independent incidents across failure families, and clear separation of case-level independence and replayed diagnostics. The observed class signature must not be confused with a verified infrastructure root cause.

## Interpretation boundaries

Exact-match reference labels reflect *observed supported findings*, not evidence of fully autonomous remediation, Watcher audits, alert delivery, or root-cause confirmation beyond what the logs establish. This benchmark cannot substantiate those features from the original proposal. The current scores are on a small scenario-based benchmark, with class imbalance and deliberate paired states, and are not estimates of general cloud reliability.

## Files

- `metrics/per_case.csv`: 43 report rows including 3 calibration reports; filter `split == holdout` for evaluation.
- `metrics/summary.csv`: separate calibration and held-out summaries; **ignore calibration accuracy because its reference is a placeholder**.
- `metrics/confusion.csv`: observed label confusion counts.
- `figures/diagnosis_accuracy.png`, `response_time.png`, `scenario_matrix.png`.
