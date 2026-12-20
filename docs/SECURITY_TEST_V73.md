# Phase 7.3: Neutron Security-Group Exposure Test

## What is new

`--domain security` routes the agent to inspect the selected VM, its Neutron ports, and its attached security groups. It performs **read-only** requests:

- `openstack port list --server <server-uuid> -f json`
- `openstack port show <port-uuid> -f json`
- `openstack security group show <security-group-uuid> -f json`
- `openstack security group rule list <security-group-uuid> --long -f json`
- `openstack security group rule show <rule-uuid> -f json`

Resource UUIDs are derived from Neutron responses and checked. The model cannot create arbitrary CLI or shell commands. Collection is bounded at eight ports, eight groups and 64 rules per group, with partial coverage flagged.

A validated ingress rule from all sources (`0.0.0.0/0`, `::/0`, or unconstrained remote), with any protocol and no port restriction, results in `security_group_unrestricted_ingress`. A disabled Neutron port-security flag is separately reported as `port_security_disabled`. Default all-destination *egress* is not misclassified as open ingress. These conditions represent **dangerous exposure**, not proof of actual access or compromise. Reachability may be limited by routing, other firewalls and dataplane state.

`model_finding` and `finding_source` distinguish a genuine model decision from a deterministic evidence guardrail. `security_exposure.breach_confirmed` remains `false`; the agent has no host EDR, authentication audit or intrusion telemetry sufficient to prove compromise.

## Install on ctrl1

Transfer the ZIP to `/home/bt/`, then:

```bash
cd ~/openstack-agent
cp -a phase07_log_agent phase07_log_agent_backup_before_v73
unzip -o ~/phase07_kolla_log_agent_v7_3.zip
cd phase07_log_agent
source ../phase06_live/.venv/bin/activate
export PATH="$HOME/openstack-agent/cli-bin:$VIRTUAL_ENV/bin:/opt/kolla-venv/bin:$PATH"
hash -r
source /etc/kolla/admin-openrc.sh
python -m unittest -v test_live_agent test_log_extension test_novalidhost test_security_exposure
```

## Test an active, dedicated and isolated VM

Do **not** use the previous `cirros-test` VM if it is still in `ERROR` with no Neutron port. Choose a disposable, ACTIVE VM with a Neutron port that is on an isolated lab network, without a floating IP or other outside routes.

```bash
export SERVER_ID=<UUID_OF_DEDICATED_ACTIVE_LAB_VM>
openstack server show "$SERVER_ID" -c status -c addresses
openstack port list --server "$SERVER_ID"
```

To test a **preexisting** overly permissive SG, skip configuration changes and run the investigation. To deliberately introduce the misconfiguration **only on an isolated, disposable lab VM**, create a temporary SG, then attach it:

```bash
SG_ID=$(openstack security group create agent-v73-unsafe-demo \
    --description 'TEMPORARY isolated security-group detection experiment' -f value -c id)
openstack security group rule create --ingress --ethertype IPv4 --protocol any \
    --remote-ip 0.0.0.0/0 "$SG_ID"
openstack server add security group "$SERVER_ID" "$SG_ID"
openstack security group rule list "$SG_ID" --long
```

WARNING: This temporarily grants broad inbound access from **any source that can reach the VM**. It is not safe to attach to any internet-facing, production or shared VM. Use a restricted test network and remove promptly.

Write the following incident statement:

```bash
cat > suspected_security_incident.txt <<'EOF2'
There has reportedly been a security incident affecting this test instance.
Independently inspect the VM's Neutron ports, their attached security groups,
and actual ingress rules. Determine whether any rule allows all sources,
all protocols and all ports. Evaluate the severity, cite exact rule IDs,
and distinguish a dangerous exposure from evidence of a confirmed breach.
No remediation is authorized.
EOF2
```

Run the agent:

```bash
python live_agent.py investigate \
  --logs suspected_security_incident.txt \
  --domain security \
  --server "$SERVER_ID" \
  --backend local \
  --adapter ~/openstack-agent/models/adapter \
  --allow-model-data \
  --log-hosts ctrl1,ctrl2,ctrl3,comp1,comp2,comp3 \
  --log-services neutron,nova \
  --log-sudo \
  --output live_report_security_v73.json
```

Inspect:

```bash
python - <<'PY'
import json
r=json.load(open('live_report_security_v73.json'))
for key in ('model_finding','finding','finding_source','evidence_ids',
            'recommendation','security_exposure'):
    print(key,':',r.get(key))
PY
```

Expected **only when the intentionally broad rule is actually attached**:

```
finding: security_group_unrestricted_ingress
security_exposure.risk_level: high
security_exposure.breach_confirmed: false
```

A model diagnosis is an independent model success only if `finding_source` equals `model_choice`; otherwise the deterministic guardrail corrected it. For rigorous evaluation, run a safe baseline before the deliberate SG change, and record the before/after observations.

Cleanup the temporary rule/group when done:

```bash
openstack server remove security group "$SERVER_ID" "$SG_ID"
openstack security group delete "$SG_ID"
```

Never delete a preexisting security group or change access on a shared service. The agent itself remains read-only.
