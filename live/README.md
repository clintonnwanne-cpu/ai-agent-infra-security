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

## How the published results were produced (GitHub Actions)

The December 7, 2026 results in the main README came from
`.github/workflows/live-eks-verification.yml`. A push to the `live-run`
branch runs `up`, `test`, then `down`; `down` runs even if an earlier step
fails. The job signs in to AWS through GitHub's OIDC provider, so no AWS keys
are stored in GitHub. Evidence from both runs is in
[`evidence/2026-12-07/`](evidence/2026-12-07/README.md).

The lab role's trust policy, exactly as used:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com"},
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
      "StringLike": {"token.actions.githubusercontent.com:sub": "repo:clintonnwanne-cpu/ai-agent-infra-security:ref:refs/heads/live-run"}
    }
  }]
}
```

The role had `AdministratorAccess`, because Terraform creates VPC, EKS, IAM and
KMS resources, and a 4-hour maximum session. It was deleted right after the
runs, so the workflow cannot run until a role is recreated.

Already in place: actions pinned to commit SHAs, `GITHUB_TOKEN` limited to
`id-token: write` and `contents: read`, one run at a time (`concurrency`), the
account guard, and an EKS API reachable only from the runner's own IP as a
`/32`.

If you reuse this, harden it further than this lab did:

- Match `sub` with `StringEquals` on the exact value. There is no wildcard
  above, but `StringEquals` makes that impossible to get wrong later.
- Run the job in a GitHub Environment with a required reviewer and trust
  `repo:OWNER/REPO:environment:NAME` instead of a branch, so a push alone
  cannot start a paid run with admin rights.
- Replace `AdministratorAccess` with a scoped policy, and put a permissions
  boundary on the roles Terraform creates.
- Repositories created after July 15, 2026, or opted in to immutable subject
  claims, get a `sub` that includes owner and repository IDs. Match the format
  your repository actually issues.
- Delete the role when you are done.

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
