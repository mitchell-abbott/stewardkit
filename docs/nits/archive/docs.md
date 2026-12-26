# Archived Docs Nits

Resolved and closed nits archived from `docs/nits/docs.md`.

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Resolved` |  | `.stewardkit/specialists/{backend,code-review,triage}/SKILL.md` | Sync pre-existing `internal/` package-inventory bullets to include `simplify` (alongside PR 2 `internal/simplify/` 27+9 expansion). (feat/v1-2-language-parity-core-and-lock, logged Dec 16, 2026, 5:48 PM CST; resolved in PR 2) |
| `Resolved` |  | `docs/how-it-works.md:356` | Add `comments.go` to the `internal/prescreens` file-inventory parenthetical. (feat/v1-2-language-parity-core-and-lock, logged Dec 16, 2026, 6:23 PM CST; resolved in Round 6) |
| `Resolved` |  | `README.md:187,198` | Mention [stewardkit.bar] audit controls backfill & stewardkit skills sync-metadata in copy-paste AI upgrade prompts. (feat/sdlc-specialists-routing-playbooks, logged Dec 23, 2026, 8:33 PM CST) (Resolved in spec hardening pass.) |
| `Resolved` |  | `.stewardkit/specialists/git-workflow/SKILL.md:21` | context line still mentions Go >= 1.24 and 2 direct deps instead of Go >= 1.26 and 6 vetted direct deps (feat/sdlc-specialists-routing-playbooks, logged Dec 23, 2026, 8:55 PM CST) (Already updated to Go >= 1.26 and 7 vetted direct deps.) |
| `Resolved` |  | `docs/configuration.md:1388-1396` | Optional polish: add a STEWARDKIT_HARNESS row to the Hook Environment Overrides summary table (already documented under hooks compact-reminder). (feat/sdlc-specialists-routing-playbooks, logged Dec 23, 2026, 9:11 PM CST) (Resolved in spec hardening pass.) |
| `Resolved` |  | `.stewardkit/specialists/{code-review,refactoring,triage,security-audit,release-manager,systems-cli,verifier}/SKILL.md` | Update remaining 11-key local allowlist references to 12-key on the next intentional specialist Markdown body refresh so generated_at updates cleanly. (feat/sdlc-specialists-routing-playbooks, logged Dec 24, 2026, 12:25 AM CST) (Updated all 12 repo-stored specialist bodies to 12-key allowlist with hygiene.allow_agent_allow_once and bumped generated_at.) |
| `Resolved` |  | `README.md:444` | Update pre-existing README count drift: "All 17 CLI subcommands support --json" (feat/sdlc-specialists-routing-playbooks, logged Dec 24, 2026, 9:10 PM CST) (Already updated to 18 CLI subcommands.) |
| `Resolved` |  | `docs/tests.md:692` | TestReadSpecFileBoundedSecurity bullet could optionally mention non-blocking POSIX FIFO rejection (spec_fifo_unix_test.go). (feat/architect-first-spec-handoff, logged Dec 25, 2026, 12:56 PM CST) (Resolved in spec hardening pass.) |
| `Resolved` |  | `docs/configuration.md:1414-1429` | Optionally add an architect_spec_missing / architect_handoff row to the Profile-Calibrated Enforcement Matrix summary table. (feat/architect-first-spec-handoff, logged Dec 25, 2026, 2:02 PM CST) (Resolved in spec hardening pass.) |
| `Resolved` |  | `internal/prescreens/dedup.go:944` | Fix stale doc comment prefix (`// spanStats evaluates...` -> `// validateCloneSpan evaluates...`) if still present after Round 2 refactor. (feat/v1-2-dedup-prescreen, logged Dec 15, 2026, 10:59 PM CST) (Fixed to validateCloneSpan.) |
