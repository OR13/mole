"""Freeze private inputs and produce a two-task Astra-only Ahu plan (Python 3.8+)."""

import argparse
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / ".state"
SKILL = ROOT / ".agents/skills/mole-iteration/SKILL.md"
FIXTURES = ROOT / ".ahu/fixtures"
ASTRA_MODEL = "gpt-6.2-astra#medium"
HANDOFF = """Use only the frozen assignment and evidence, and the supplied role and
skill. Do not use tools, network access, files beyond the packet, or write any
changes. Give only one JSON object, without Markdown.
"""


def pack(source, directory, name):
    data = source.read_bytes()
    data.decode("utf-8")
    (directory / name).write_bytes(data)
    return {"path": name, "sha256": hashlib.sha256(data).hexdigest()}


def task(task_id, agent, role, skill, fields, timeout, needs=None):
    return {
        "id": task_id,
        "agent": agent,
        "harness": "codex",
        "acp_mode": "read-only",
        "model": ASTRA_MODEL,
        "prompt": task_id + ".txt",
        "inputs": ["assignment.md", "evidence.md"],
        "agent_definition": role,
        "required_skills": {"mole-iteration": skill},
        "needs": needs or [],
        "timeout_seconds": timeout,
        "attempts": 2,
        "json": {"required": list(fields), "max_words": fields},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", help="name under .state/; must not exist")
    parser.add_argument("--assignment", type=Path)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    if not args.run or args.run in (".", "..") or any(
        c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
        for c in args.run
    ):
        parser.error("run name must be a single safe path component")
    if (args.assignment is None) != (args.evidence is None):
        parser.error("provide both --assignment and --evidence, or use the bundled fixture")
    if STATE.is_symlink():
        parser.error(".state must not be a symlink")
    STATE.mkdir(mode=0o700, exist_ok=True)
    run = STATE / args.run
    run.mkdir(mode=0o700)
    freeze = run / "frozen"
    freeze.mkdir(mode=0o700)
    worker_pin = pack(ROOT / ".ahu/agents/worker.md", freeze, "worker.md")
    architect_pin = pack(ROOT / ".ahu/agents/architect.md", freeze, "architect.md")
    skill_pin = pack(SKILL, freeze, "skill.md")
    pack(args.assignment or FIXTURES / "assignment.md", freeze, "assignment.md")
    pack(args.evidence or FIXTURES / "evidence.md", freeze, "evidence.md")
    (freeze / "proposal.txt").write_text(
        HANDOFF + "Return three strings, one sentence each: proposal (up to 55 words), "
        "evidence (up to 45 words), and acceptance (up to 35 words). "
        "Use about 20 words in each; do not make lists.\n",
        encoding="utf-8",
    )
    (freeze / "review.txt").write_text(
        HANDOFF + "Check the prerequisite result. Return disposition (accept, revise, "
        "or quarantine), reason (up to 65 words), and human_next (up to 45 words) "
        "as three strings. Use one sentence per field.\n",
        encoding="utf-8",
    )
    plan = {
        "tasks": [
            task(
                "proposal", "mole-worker", worker_pin, skill_pin,
                {"proposal": 55, "evidence": 45, "acceptance": 35}, 240,
            ),
            task(
                "review", "mole-architect", architect_pin, skill_pin,
                {"disposition": 1, "reason": 65, "human_next": 45}, 100,
                needs=["proposal"],
            ),
        ]
    }
    (freeze / "plan.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    print(run.relative_to(ROOT))


if __name__ == "__main__":
    main()
