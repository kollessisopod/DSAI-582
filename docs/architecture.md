# Architecture

The final Phase 7.3 implementation is `agent/live_agent.py`.

1. A user provides an incident description, resource UUID(s), and optionally a domain.
2. `ROUTES` restricts which tools are available for that domain.
3. The local Qwen2.5-7B-Instruct model (optionally with a QLoRA adapter) selects
   from the allowed tool choices; the controller executes static OpenStack CLI calls.
4. The optional `KollaLogCollector` samples bounded log windows from allowed
   local/SSH hosts and service paths, including archived `.gz` files.
5. Every tool result is given an evidence ID. The model selects a diagnosis
   from `FINDINGS`; software verifies evidence references and may apply narrowly
   defined guardrails while retaining the original `model_finding`.
6. The controller writes a JSON report with tool trace, finding, evidence IDs,
   source attribution, recommendation, and limitations.

This is **read-only** diagnostic code. The evaluation runners are separate programs
and may create/modify temporary lab resources; they are not part of the agent.

## Files
- `agent/live_agent.py`: CLI allowlist, routing, local model, diagnostic controller, report output.
- `agent/kolla_logs.py`: bounded local/SSH log collection.
- `agent/kolla_log_probe.py`: static log-file probe.
- `tests/`: mocked regression tests.
- `evaluation/scripts/`: benchmark and scoring harness.
