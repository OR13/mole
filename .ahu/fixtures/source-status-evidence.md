# MoLE source-status fixture, checked 2026-12-08

- Repository baseline at ddb0d62: SPEC-COVERAGE.md explicitly maps the July 6
  `-00` drafts. The default features enable only `std`. The optional
  `exp-ihat` shows agreement with an earlier IHAT reference; the README
  explicitly says this is not deployable or audited.
- IETF Datatracker: [Protocols -01](https://datatracker.ietf.org/doc/draft-jms-mole-protocols/01/)
  and [HTTP Transport -01](https://datatracker.ietf.org/doc/draft-jms-mole-http-transport/01/)
  were posted November 2, 2026 as individual Internet-Drafts. Their existence
  does not prove compatibility with this checkout's older fixtures.
- Chris Patton's [reference implementation and generated KAT update](https://github.com/Moderation-of-unLinkable-Endorsements/vole-mole-rs/pull/10)
  merged December 8. He describes that repository as where future breaking
  changes land first. This is a reference update, not production assurance or an
  IETF standards decision, and no check in this fixture compares its vectors
  with this checkout.
