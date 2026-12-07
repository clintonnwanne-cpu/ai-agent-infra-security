#!/usr/bin/env python3
"""Turn one live run's raw logs into timing evidence. Reads logs only; makes no cloud calls.

Inputs (both written by live/run_live_test.sh):
  timeline.log  lines: "<epoch-seconds> <event> [detail]"
  verifier.log  output of scripts/verify_aws_containment.py contained
Every elapsed time is measured from the moment the kill switch started.
"""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re

OBS = re.compile(r"^(\S+) existing_session=(\S+) new_assumption=(\S+)$")
SESSION_DENIALS = {"UnauthorizedOperation", "AccessDenied", "AccessDeniedException"}
ASSUMPTION_DENIALS = {"AccessDenied", "AccessDeniedException"}


def read_timeline(text):
    """First occurrence of each event: {event: (epoch, detail)}."""
    events = {}
    for line in text.splitlines():
        parts = line.split(maxsplit=2)
        if len(parts) < 2:
            continue
        try:
            stamp = float(parts[0])
        except ValueError:
            continue
        events.setdefault(parts[1], (stamp, parts[2] if len(parts) == 3 else ""))
    return events


def read_verifier(text):
    first = {"session": None, "assumption": None, "both": None}
    probes = 0
    for line in text.splitlines():
        match = OBS.match(line.strip())
        if not match:
            continue
        probes += 1
        at = datetime.fromisoformat(match[1]).timestamp()
        session = match[2] in SESSION_DENIALS
        assumption = match[3] in ASSUMPTION_DENIALS
        if session and first["session"] is None:
            first["session"] = at
        if assumption and first["assumption"] is None:
            first["assumption"] = at
        if session and assumption and first["both"] is None:
            first["both"] = at
    return first, probes, "OBSERVED: both probes denied" in text


def summarize(timeline_text, verifier_text):
    events = read_timeline(timeline_text)
    if "killswitch_start" not in events:
        raise ValueError("timeline has no killswitch_start event")
    start = events["killswitch_start"][0]

    def since_event(name):
        return round(events[name][0] - start, 1) if name in events else None

    def since(at):
        return None if at is None else round(at - start, 1)

    first, probes, passed = read_verifier(verifier_text)
    exit_detail = events.get("killswitch_end", (None, ""))[1]
    return {
        "measured_from": "kill switch start",
        "killswitch_runtime_s": since_event("killswitch_end"),
        "killswitch_exit_code": int(exit_detail) if exit_detail.isdigit() else None,
        "aws": {
            "verifier_passed": passed,
            "probe_iterations": probes,
            "existing_session_denied_s": since(first["session"]),
            "new_assumption_denied_s": since(first["assumption"]),
            "both_denied_same_iteration_s": since(first["both"]),
        },
        "kubernetes": {
            "rbac_list_pods_denied_s": since_event("rbac_denied"),
            "agent_token_first_refused_s": since_event("token_refused"),
            "agent_token_first_refusal_type": events.get("token_refused", (None, None))[1],
            "agent_token_invalid_s": since_event("token_invalid"),
            "cooperative_pod_gone_s": since_event("pod_gone:agent-cooperative"),
            "unlabeled_sigterm_ignoring_pod_gone_s":
                since_event("pod_gone:agent-unlabeled-ignores-sigterm"),
            "all_agent_pods_gone_s": since_event("all_pods_gone"),
        },
        "caveats": [
            "One run, one region, one session, one EC2 read and one assumption path.",
            "Times include probe latency; each probe iteration takes a few seconds.",
            "Not a global revocation-latency guarantee for every AWS action.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args()
    summary = summarize((args.run_dir / "timeline.log").read_text(),
                        (args.run_dir / "verifier.log").read_text())
    (args.run_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
