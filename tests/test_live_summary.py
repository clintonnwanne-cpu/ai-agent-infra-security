"""Offline tests for live-run timing evidence; no cloud calls."""
import importlib.util
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("summary", ROOT / "live/summarize_run.py")
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)

START = 1796660000.0  # epoch used in the synthetic timeline below


def iso(offset):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(START + offset, timezone.utc).isoformat()


TIMELINE = "\n".join([
    f"{START + 0.0} killswitch_start",
    f"{START + 6.2} killswitch_end 0",
    f"{START + 5.0} rbac_denied",
    f"{START + 5.5} token_refused forbidden",
    f"{START + 7.9} token_invalid",
    f"{START + 9.0} pod_gone:agent-cooperative",
    f"{START + 36.4} pod_gone:agent-unlabeled-ignores-sigterm",
    f"{START + 36.4} all_pods_gone",
    f"{START + 40.0} rbac_denied",  # later duplicates never override the first observation
])

VERIFIER = "\n".join([
    f"{iso(-2.0)} existing_session=success new_assumption=success",
    f"{iso(3.1)} existing_session=success new_assumption=AccessDenied",
    f"{iso(6.0)} existing_session=ExpiredToken new_assumption=AccessDenied",  # inconclusive, not a denial
    f"{iso(8.4)} existing_session=UnauthorizedOperation new_assumption=AccessDenied",
    "OBSERVED: both probes denied in this iteration, 12.0s after verifier start.",
])


class LiveSummaryTests(unittest.TestCase):
    def test_elapsed_times_are_measured_from_kill_switch_start(self):
        result = summary.summarize(TIMELINE, VERIFIER)
        self.assertEqual(result["killswitch_runtime_s"], 6.2)
        self.assertEqual(result["killswitch_exit_code"], 0)
        self.assertEqual(result["aws"]["new_assumption_denied_s"], 3.1)
        self.assertEqual(result["aws"]["existing_session_denied_s"], 8.4)
        self.assertEqual(result["aws"]["both_denied_same_iteration_s"], 8.4)
        self.assertTrue(result["aws"]["verifier_passed"])
        self.assertEqual(result["aws"]["probe_iterations"], 4)
        k8s = result["kubernetes"]
        self.assertEqual(k8s["rbac_list_pods_denied_s"], 5.0)
        self.assertEqual(k8s["agent_token_first_refused_s"], 5.5)
        self.assertEqual(k8s["agent_token_first_refusal_type"], "forbidden")
        self.assertEqual(k8s["agent_token_invalid_s"], 7.9)
        self.assertEqual(k8s["cooperative_pod_gone_s"], 9.0)
        self.assertEqual(k8s["unlabeled_sigterm_ignoring_pod_gone_s"], 36.4)

    def test_inconclusive_errors_are_not_counted_as_denials(self):
        verifier = f"{iso(4.0)} existing_session=ExpiredToken new_assumption=InvalidIdentityToken"
        result = summary.summarize(TIMELINE, verifier)
        self.assertIsNone(result["aws"]["existing_session_denied_s"])
        self.assertIsNone(result["aws"]["new_assumption_denied_s"])
        self.assertFalse(result["aws"]["verifier_passed"])

    def test_missing_observations_stay_null(self):
        result = summary.summarize(f"{START} killswitch_start", "")
        self.assertIsNone(result["killswitch_runtime_s"])
        self.assertIsNone(result["kubernetes"]["all_agent_pods_gone_s"])

    def test_requires_kill_switch_start(self):
        with self.assertRaises(ValueError):
            summary.summarize(f"{START} rbac_denied", VERIFIER)


class HarnessTests(unittest.TestCase):
    def test_harness_syntax_and_usage_without_cloud_calls(self):
        script = ROOT / "live/run_live_test.sh"
        subprocess.run(["bash", "-n", str(script)], check=True)
        result = subprocess.run(["bash", str(script)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("preflight", result.stdout)

    def test_account_guard_runs_before_any_aws_change(self):
        # With no EXPECTED_ACCOUNT_ID, status must stop at the guard.
        env = {"PATH": "/usr/bin:/bin", "HOME": "/tmp"}
        result = subprocess.run(["bash", str(ROOT / "live/run_live_test.sh"), "status"],
                                capture_output=True, text=True, env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("EXPECTED_ACCOUNT_ID", result.stderr)


if __name__ == "__main__":
    unittest.main()
