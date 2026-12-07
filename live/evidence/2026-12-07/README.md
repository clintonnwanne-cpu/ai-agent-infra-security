# Live kill-switch evidence, December 7, 2026

Raw evidence from the two live runs described in the main README's
[Measured on a real EKS cluster](../../../README.md#measured-on-a-real-eks-cluster)
section. Both ran from GitHub Actions against a disposable EKS cluster
(us-east-2, Kubernetes 1.35, platform eks.29) in a personal lab account. Every
resource was destroyed afterward.

| Folder | GitHub Actions run | Result |
| --- | --- | --- |
| `run-1-failed-47861525437/` | [47861525437](https://github.com/clintonnwanne-cpu/ai-agent-infra-security/actions/runs/47861525437) | Failed. IAM rejected the trust-policy deny (`MalformedPolicyDocument`); kill switch exited 1; new sign-ins were not blocked. |
| `run-2-verified-47868734986/` | [47868734986](https://github.com/clintonnwanne-cpu/ai-agent-infra-security/actions/runs/47868734986) | `LIVE VERIFIED` at commit `f78097e`, after the fix. |

## What each file is

- `summary.json`: the measured times, in seconds from kill switch start.
- `timeline.log`: raw events with Unix timestamps (kill switch start and end,
  RBAC denial, token refusal, each pod disappearing).
- `verifier.log`: the AWS probe, roughly one iteration per second, recording
  whether the agent's existing session and a new web-identity sign-in were
  allowed or denied.
- `killswitch.log`: the kill switch's own output. Run 1 shows the IAM error.
- `trust-policy-after.json`, `quarantine-policy.json`: the policies read back
  from IAM after the kill switch ran.
- `baseline.json`, `baseline.log`: proof that access worked before the kill
  switch (hashes only, no credentials).
- `run.json`: region, versions and the exact repo commit tested.

## Provenance

The live workflow uploaded these as the `live-evidence` artifact (IDs
16081851182 and 16083189612). A separate workflow with no AWS access,
[run 47876581838](https://github.com/clintonnwanne-cpu/ai-agent-infra-security/actions/runs/47876581838),
downloaded both artifacts and printed a SHA-256 checksum of every file on the
GitHub runner. The files here match those checksums; `SHA256SUMS` lists them.
They were copied into the repo because the workflow keeps artifacts for 30
days and GitHub keeps run logs for a limited time.

To check the files have not changed since:

```bash
cd live/evidence/2026-12-07 && sha256sum -c SHA256SUMS
```

The files contain role and OIDC provider ARNs, which include the lab account
ID. They contain no credentials or tokens.
