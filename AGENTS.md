# Working on MoLE

- Treat this crate as experimental. Separate checked draft text, reference implementation behavior, and local experimental decisions. An implementation or successful interoperability test is not an audit, final standard, or production approval.
- For a protocol claim, name the draft and revision/section or the exact upstream commit. Mark unresolved behavior and avoid inventing a replacement for missing specification text.
- Keep each change in a short-lived worktree. Preserve the default build and its no-std contract; keep experimental code behind existing feature boundaries. Run the applicable checks in `.github/workflows/ci.yml`.
- Use the [MoLE Ahu iteration skill](.agents/skills/mole-iteration/SKILL.md) for a bounded worker proposal and a separately run architect review. Both roles use Codex Astra. An agent result is not permission to edit, land, or publish. Ask a human before implementing changes to any cryptographic construction, trust boundary, wire behavior, or publication.
- Never pass credentials, unpublished correspondence, or unrelated project files to a task. Use a minimal explicitly reviewed evidence packet. Commit roles, skills and repeatable fixtures, not local run state.
