"""Offline rehearsal of live/run_live_test.sh `test` with fake aws/kubectl/terraform.

The fakes model the behaviour the live run measures: IAM denial arrives a few
seconds after the quarantine write, RBAC removal is immediate, the agent token
stops authenticating once its ServiceAccount is deleted, and a pod that ignores
SIGTERM outlives a cooperative one. No network, credentials or cloud calls.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
ACCOUNT = "111111111111"
ROLE = "ai-agent-security-lab-ai-agent-role"

FAKE_COMMON = textwrap.dedent(f"""\
    import base64, json, os, sys, time
    from pathlib import Path
    S = Path(os.environ["FAKE_STATE"])
    ROLE = "{ROLE}"
    ACCOUNT = "{ACCOUNT}"
    def since(name):
        p = S / name
        return time.time() - float(p.read_text()) if p.exists() else None
    def mark(name):
        p = S / name
        if not p.exists():
            p.write_text(str(time.time()))
    def opt(args, name, default=None):
        return args[args.index(name) + 1] if name in args else default
    def fail(code, msg, rc=254):
        sys.stderr.write(f"An error occurred ({{code}}) when calling the operation: {{msg}}\\n")
        sys.exit(rc)
    """)

FAKE_AWS = FAKE_COMMON + textwrap.dedent("""\
    args = sys.argv[1:]
    service, op = args[0], args[1]
    agent = os.environ.get("AWS_ACCESS_KEY_ID") == "captured"
    denied = (since("quarantined") or -1) > 2.0       # IAM propagation delay
    trust_denied = (since("trust_blocked") or -1) > 1.0
    query = opt(args, "--query")
    def out(obj):
        if query == "cluster.version": print("1.35")
        elif query == "cluster.platformVersion": print("eks.5")
        elif query == "PolicyDocument": print(json.dumps(obj["PolicyDocument"]))
        elif query == "Role.AssumeRolePolicyDocument": print(json.dumps(obj["Role"]["AssumeRolePolicyDocument"]))
        else: print(json.dumps(obj))
        sys.exit(0)
    if (service, op) == ("sts", "get-caller-identity"):
        arn = f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/probe" if agent else f"arn:aws:iam::{ACCOUNT}:user/operator"
        out({"Account": ACCOUNT, "Arn": arn})
    if (service, op) == ("sts", "assume-role-with-web-identity"):
        if trust_denied: fail("AccessDenied", "Not authorized to perform sts:AssumeRoleWithWebIdentity")
        out({"Credentials": {"AccessKeyId": "captured", "SecretAccessKey": "s", "SessionToken": "t",
                             "Expiration": "2099-01-01T00:00:00Z"}})
    if (service, op) == ("ec2", "describe-instances"):
        if agent and denied: fail("UnauthorizedOperation", "You are not authorized")
        out({"Reservations": []})
    if (service, op) == ("iam", "get-role"):
        trust = json.loads((S / "trust.json").read_text())
        out({"Role": {"Arn": f"arn:aws:iam::{ACCOUNT}:role/{ROLE}", "AssumeRolePolicyDocument": trust}})
    if (service, op) == ("iam", "put-role-policy"):
        (S / "policy.json").write_text(opt(args, "--policy-document")); mark("quarantined"); sys.exit(0)
    if (service, op) == ("iam", "update-assume-role-policy"):
        (S / "trust.json").write_text(opt(args, "--policy-document")); mark("trust_blocked"); sys.exit(0)
    if (service, op) == ("iam", "get-role-policy"):
        if not (S / "policy.json").exists(): fail("NoSuchEntity", "The role policy was not found")
        out({"PolicyDocument": json.loads((S / "policy.json").read_text())})
    if (service, op) == ("eks", "describe-cluster"): out({"cluster": {"version": "1.35"}})
    if (service, op) == ("eks", "update-kubeconfig"): sys.exit(0)
    fail("UnexpectedCall", " ".join(args), 99)
    """)

FAKE_KUBECTL = FAKE_COMMON + textwrap.dedent("""\
    args = sys.argv[1:]
    VALUED = {"--context", "-n", "--namespace", "--kubeconfig", "--field-selector", "-o",
              "--as", "--as-group", "--duration", "--audience", "--request-timeout", "-f"}
    words, skip = [], False
    for a in args:
        if skip: skip = False; continue
        if a in VALUED: skip = True; continue
        if not a.startswith("-"): words.append(a)
    def gone(pod):
        t = since("pods_deleted")
        return t is not None and t > (1.0 if pod == "agent-cooperative" else 4.0)
    if "version" in words:
        print(json.dumps({"clientVersion": {"minor": "35"}})); sys.exit(0)
    if "--kubeconfig" in args:          # the agent's own token
        if since("sa_deleted") is not None:
            sys.stderr.write("error: You must be logged in to the server (Unauthorized)\\n"); sys.exit(1)
        if since("rb_deleted") is not None:
            sys.stderr.write('Error from server (Forbidden): pods is forbidden\\n'); sys.exit(1)
        sys.exit(0)
    if words[:2] == ["config", "view"]:
        print(json.dumps({"clusters": [{"cluster": {"server": "https://fake", "certificate-authority-data": "Q0E="}}]}))
        sys.exit(0)
    if words[:2] == ["auth", "can-i"]:
        if since("rb_deleted") is not None: print("no"); sys.exit(1)
        print("yes"); sys.exit(0)
    if words[:2] == ["create", "token"]:
        b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
        print(b({"alg": "none"}) + "." + b({"exp": time.time() + 3600, "sub": "sa"}) + ".sig"); sys.exit(0)
    if words[:1] == ["delete"]:
        kind = words[1]
        mark({"rolebinding": "rb_deleted", "serviceaccount": "sa_deleted", "pods": "pods_deleted"}[kind]); sys.exit(0)
    if words[:2] == ["get", "pods"]:
        for pod in ("agent-cooperative", "agent-unlabeled-ignores-sigterm"):
            if not gone(pod): print("pod/" + pod)
        sys.exit(0)
    if words[:2] == ["get", "pod"]: sys.exit(0)
    sys.stderr.write("unexpected kubectl call: " + " ".join(args) + "\\n"); sys.exit(99)
    """)


class LiveHarnessRehearsal(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = self.tmp / "bin"; self.bin.mkdir()
        self.state = self.tmp / "state"; self.state.mkdir()
        self.home = self.tmp / "home"; (self.home / ".ai-agent-live").mkdir(parents=True)
        (self.state / "trust.json").write_text(json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Federated": "oidc"},
             "Action": "sts:AssumeRoleWithWebIdentity"}]}))
        for name, body in (("aws", FAKE_AWS), ("kubectl", FAKE_KUBECTL)):
            path = self.bin / name
            path.write_text("#!/usr/bin/env python3\n" + body)
            path.chmod(0o755)
        for name, body in (("terraform", 'echo "Terraform v1.9.8"'),
                           ("curl", 'echo 203.0.113.10')):
            path = self.bin / name
            path.write_text("#!/usr/bin/env bash\n" + body + "\n")
            path.chmod(0o755)
        tfvars = {"operator_public_access_cidrs": ["203.0.113.10/32"], "kubernetes_version": "1.35"}
        (self.home / ".ai-agent-live/live.tfvars.json").write_text(json.dumps(tfvars))

    def test_full_test_phase_records_every_measurement(self):
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.home),
               "FAKE_STATE": str(self.state), "EXPECTED_ACCOUNT_ID": ACCOUNT}
        result = subprocess.run(["bash", str(ROOT / "live/run_live_test.sh"), "test"],
                                env=env, capture_output=True, text=True, timeout=240)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("LIVE VERIFIED", result.stdout)
        runs = list((self.home / "ai-agent-live-evidence").iterdir())
        self.assertEqual(len(runs), 1)
        summary = json.loads((runs[0] / "summary.json").read_text())
        aws, k8s = summary["aws"], summary["kubernetes"]
        self.assertTrue(aws["verifier_passed"])
        self.assertEqual(summary["killswitch_exit_code"], 0)
        for value in (aws["existing_session_denied_s"], aws["new_assumption_denied_s"],
                      k8s["rbac_list_pods_denied_s"], k8s["agent_token_invalid_s"],
                      k8s["cooperative_pod_gone_s"], k8s["unlabeled_sigterm_ignoring_pod_gone_s"]):
            self.assertIsNotNone(value)
            self.assertGreaterEqual(value, 0)
        # The non-cooperative pod must outlive the cooperative one.
        self.assertGreater(k8s["unlabeled_sigterm_ignoring_pod_gone_s"], k8s["cooperative_pod_gone_s"])
        # Evidence must not contain tokens or session secrets.
        for path in runs[0].iterdir():
            text = path.read_text()
            self.assertNotIn("SessionToken", text, path.name)
            self.assertNotIn(".sig", text, path.name)

    def test_refuses_a_second_run_on_an_already_quarantined_role(self):
        (self.state / "policy.json").write_text("{}")
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.home),
               "FAKE_STATE": str(self.state), "EXPECTED_ACCOUNT_ID": ACCOUNT}
        result = subprocess.run(["bash", str(ROOT / "live/run_live_test.sh"), "test"],
                                env=env, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already quarantined", result.stderr)

    def test_wrong_account_stops_before_any_change(self):
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.home),
               "FAKE_STATE": str(self.state), "EXPECTED_ACCOUNT_ID": "222222222222"}
        result = subprocess.run(["bash", str(ROOT / "live/run_live_test.sh"), "test"],
                                env=env, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected 222222222222", result.stderr)
        self.assertFalse((self.state / "quarantined").exists())


if __name__ == "__main__":
    unittest.main()
