
# Evidence-Guided Agentic AI for OpenStack
HuggingFace link: https://huggingface.co/kollessisopod/openstack-readonly-agent

A read-only diagnostic AI agent for OpenStack deployed with Kolla-Ansible.
It uses Qwen2.5-7B-Instruct (optionally with a QLoRA adapter), constrained
OpenStack CLI tools, bounded Kolla service-log collection, and evidence-linked
finding reports.

**Status:** Research prototype evaluated on a six-node lab deployment.
The diagnostic agent does not remediate faults, perform continuous monitoring,
or assert an infrastructure root cause when only a failed operation is verified.

## Repository layout

- `notebooks/` — six phase notebooks (already uploaded separately to this repo).
- `agent/` — final Phase 7.3 production diagnostic implementation.
- `tests/` — mocked tests; no live cloud required.
- `evaluation/scripts/` — evaluation runner, scoring, and controlled test runners.
- `evaluation/metrics/` and `evaluation/figures/` — published aggregate results.
- `evaluation/sample_reports/` — selected sanitized report fields.
- `training/` — Phase 4 QLoRA and Phase 5 selection artifacts, including related code.
- `models/` — adapter recovery and publication instructions.
- `paper/` — IEEE manuscript PDF.
- `docs/` — architecture, evaluation, and security discussion.

## Quick start: run offline tests

Python 3.10+ is recommended. From the repository root:

```bash
PYTHONPATH=agent:evaluation/scripts python -m unittest discover -s tests -p 'test_*.py' -v
```

On Windows PowerShell:

```powershell
$env:PYTHONPATH = 'agent;evaluation/scripts'
python -m unittest discover -s tests -p 'test_*.py' -v
```

Tests use mocked OpenStack outputs. CUDA, a trained adapter, and OpenStack
credentials are **not** required for the unit tests.

## Live agent prerequisites

1. Work on an authorized OpenStack deployment with a working OpenStack CLI.
2. Install compatible CUDA PyTorch and the pinned packages in `requirements.txt`.
3. Download the upstream base model. For tuned inference, recover the separately
   retained QLoRA adapter and point `--adapter` to its directory.
4. Source your **local** OpenStack OpenRC credentials; never add them to Git.
5. Use `python agent/live_agent.py logs-preflight ...` to check permitted
   Kolla log access before running the model.
6. Examine `python agent/live_agent.py investigate --help` for the supported
   resource/domain/backend flags. Reports are written to the `--output` path.

## Evaluation

A controlled live study of 10 incident conditions produced exact diagnosis
accuracies of 80% for the base full-log model, 80% for tuned full-log,
90% for tuned CLI-only, and 10% for tuned no-tools. The toolsets differ for
CLI-only, so this is not evidence that QLoRA alone improved accuracy.

See `docs/evaluation.md` and `evaluation/EVALUATION_FINDINGS.md` for detailed
methodological caveats and `evaluation/figures/` for charts.

## Safety and reproducibility

- Agent tools are read-only and allowlisted; the agent cannot execute arbitrary commands.
- **Experiment runners are different:** they can intentionally create/change
  temporary cloud resources. Never run them in production or without reviewing
  the lab-specific safeguards and providing explicit consent.
- The Batch 2/3 scripts in `evaluation/scripts/` originally pinned lab-specific
  IDs. This public-repo package substitutes environment variables
  `OPENSTACK_EVAL_PROJECT_ID`, `OPENSTACK_EVAL_VM_ID`, and
  `OPENSTACK_EVAL_NETWORK_ID`. These scripts also assume other cluster-specific
  names, quotas, images and paths; they are an **archival starting point**, not
  portable one-command experiments.
- Do not publish raw OpenStack logs, `clouds.yaml`, OpenRC, tokens, private keys,
  or unreviewed telemetry. Check *every notebook* for embedded secrets too.
- No model adapter checkpoint was present in the retained Phase 4 ZIP; see
  `models/README.md` for how to recover it from the training machine.

## Paper

`paper/OpenStack_Agent_IEEE_Article.pdf` is the six-page IEEE-style draft.
