# Model and adapter

**Base model:** `Qwen/Qwen2.5-7B-Instruct` (downloaded from its upstream repository)

**Adaptation method:** QLoRA / PEFT. The training configuration used rank 16,
alpha 32, target modules `q_proj` and `v_proj`, two epochs, and learning rate `1e-4`.

**Adapter weights:** In this folder. Also on HuggingFace, see link: kollessisopod/openstack-readonly-agent

**Training evidence:** See `training/phase04/` and `training/phase05/`.
These outputs do not, by themselves, reproduce the exact final adapter weights.
