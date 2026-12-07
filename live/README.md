# Live verification on a real EKS cluster

`run_live_test.sh` turns the README's manual live-verification procedure into
one repeatable run: build the lab, prove the agent identity works, run the kill
switch once, measure when each control actually took effect, save the evidence,
and tear everything down.

## Rules

- **Personal lab account only.** The script refuses to run unless the signed-in
  account matches `EXPECTED_ACCOUNT_ID`. Never use an employer or client account.
- **Sign in as an IAM user or role with admin rights, not the root user.** EKS
  access entries cannot be granted to the root user.
- **Tear down the same day.** Billable while up: EKS control plane, one NAT
  gateway, one `t3.small` node, KMS keys, control-plane logs.

## Run it in AWS CloudShell (`us-east-2`)

```bash
git clone https://github.com/clintonnwanne-cpu/ai-agent-infra-security.git
cd ai-agent-infra-security
export EXPECTED_ACCOUNT_ID=<your 12-digit lab account>

live/run_live_test.sh preflight   # installs pinned tools, checks guards, terraform plan; creates nothing
live/run_live_test.sh up          # ~20 min
live/run_live_test.sh test        # ~5 min, one kill-switch run
live/run_live_test.sh down        # ~15 min
```

CloudShell ends a session after 20–30 minutes without keyboard or pointer
input, and running processes do not count as input. Keep the tab active during
`up` and `down`. Every phase can be re-run safely if the session is recycled;
Terraform state lives in the repo's `terraform/` folder in your CloudShell home
directory.

Defaults: Kubernetes `1.35` (`K8S_VERSION` to override; the script refuses
versions that are not in standard support), region `us-east-2`, and a public
EKS API restricted to the CloudShell address as a `/32`.

## What `test` does

1. Deploys two pods that use the agent ServiceAccount: one labeled and
   cooperative, one **unlabeled that ignores SIGTERM**, to model an agent that
   does not shut down politely.
2. Baselines: the agent identity can list pods via RBAC, its real ServiceAccount
   token is accepted by the API server, an existing AWS session can read EC2, and
   a new web-identity assumption succeeds. If any baseline fails, the kill
   switch is **not** run.
3. Starts the AWS verifier and a Kubernetes poller, then runs
   `scripts/kill_switch.sh` once.
4. Records, from the moment the kill switch started:
   existing-session denial, new-assumption denial, RBAC denial, agent token
   refused/invalid, and each pod's disappearance.

Evidence is written to `~/ai-agent-live-evidence/<UTC timestamp>/`:
`summary.json`, `timeline.log`, `verifier.log`, `killswitch.log`,
`baseline.json` (hashes only), and the quarantine and trust policies read back
from IAM. Credentials and tokens stay in a private temp directory that is
deleted on exit. Logs include the role ARN, which contains the account ID.

## Reading the result

`LIVE VERIFIED` means, for this one run: the kill switch exited 0, both AWS
probes were denied within the window, the agent token stopped authenticating,
and no pod using the ServiceAccount remained. It does not establish a
revocation-time guarantee for every AWS action, region or credential; times
include probe latency of a few seconds per iteration.

## Teardown

`down` removes the emergency inline policy (so Terraform can delete the
quarantined lab role), runs `terraform destroy`, and lists anything still tagged
`Project=ai-agent-infra-security`. KMS keys stay listed during their 7-day
deletion window. Removing the policy here is lab cleanup, **not** the incident
recovery procedure in the main README.

## Offline checks

```bash
python3 -m unittest discover -s tests -v
```

`tests/test_live_harness_rehearsal.py` runs the full `test` phase against fake
`aws`/`kubectl` tools that simulate IAM propagation delay, RBAC removal, token
invalidation and a slow pod. It checks wiring and evidence handling, not AWS.
