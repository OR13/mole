"""Verify a completed MoLE run's bound proposal and review (read-only)."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def load(data):
    return json.loads(data)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check(run):
    view = load(subprocess.check_output(["ahu", "maya", "inspect", str(run / "maya.sqlite")]))
    prefix = str(view["active_revision"]) + "/"
    results, sessions = {}, set()
    for task in ("proposal", "review"):
        directory = run / "run" / task
        status = load((directory / "status.json").read_bytes())
        require(status["state"] == "completed", f"{task}: {status['state']}")
        session = status["session_id"]
        require(session and session not in sessions, f"{task}: missing or reused session ID")
        sessions.add(session)
        result = status["result"]
        require(result and re.fullmatch(r"attempt-[0-9]+/result\.json", result), f"{task}: bad result path")
        path = directory / result
        require(path.resolve() == path, f"{task}: result cannot be a symlink")
        result_bytes = path.read_bytes()
        observation = view["observations"][prefix + task]
        require(observation["outcome"] == "completed", f"{task}: not completed in Maya")
        require(observation["attempt"] == status["attempt"], f"{task}: Maya attempt differs")
        require(
            observation["result_sha256"] == hashlib.sha256(result_bytes).hexdigest(),
            f"{task}: result hash differs from Maya",
        )
        results[task] = result_bytes
        if task == "review":
            review_input = (path.parent / "input.txt").read_bytes()
            require(
                review_input.endswith(b"\n\n--- Result from task: proposal ---\n" + results["proposal"]),
                "review did not receive the exact saved proposal",
            )
    review = load(results["review"])
    disposition = review.get("disposition")
    require(disposition in ("accept", "revise", "quarantine"), "unknown review disposition")
    print(json.dumps(review, indent=2, ensure_ascii=False))
    print(f"Verified separate sessions and exact proposal/review artifacts at Maya cursor {view['cursor']}.")
    print("No implementation or publication authorized.")
    return 0 if disposition == "accept" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", metavar="RUN_DIR", type=Path)
    args = parser.parse_args()
    try:
        return check(args.run.resolve())
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(2, f"Run held: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
