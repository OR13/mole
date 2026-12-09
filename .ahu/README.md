# Run one MoLE iteration

Use the Ahu build with ACP headless workers, its matching `ahu-mcp`, Python 3.8+
and a configured `codex-acp` advertising `gpt-6.2-astra#medium`. Ahu starts two
read-only Codex Astra sessions: the worker proposes one bounded change and the
architect reviews the exact proposal against the frozen assignment. There is
no alternate worker model or automatic fallback.

From this MoLE worktree:

```sh
python3 .ahu/prepare.py ihat-doc-check
OTEL_SDK_DISABLED=true ahu maya iterate .state/ihat-doc-check/frozen/plan.json .state/ihat-doc-check/run
ahu tasks status .state/ihat-doc-check/run/run
python3 .ahu/check.py .state/ihat-doc-check/run
```

The bundled fixtures ask documentation questions only. For a dated source-status
comparison, pass `--assignment .ahu/fixtures/source-status-assignment.md` and
`--evidence .ahu/fixtures/source-status-evidence.md` to the preparation command,
and recheck the sources. For another case, pass both `--assignment <text-file>`
and `--evidence <text-file>`. Both Astra sessions are hosted. Review the packet
first and exclude credentials, unpublished correspondence, and unrelated
files. The generator freezes the packet and pins the role and skill hashes in a
new, ignored `.state` directory. It will not overwrite a run. Start a fresh run
for new work; historical frozen plans keep their original assignments.

Run `check.py` even if Ahu exits successfully. It checks the Maya journal,
byte-for-byte proposal handoff and separate sessions. An `accept` is the
architect's recommendation, not permission to implement, land, or publish.
`revise`, `quarantine`, unknown verdicts, missing results and mismatches stop
the iteration. No changes to global settings are needed.
