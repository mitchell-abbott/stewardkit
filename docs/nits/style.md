# Style Nits

Optional formatting, naming, and stylistic cleanups outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `tools/bump-version/bump.go:37,47` | Update doc comments on `CheckedFiles` and `AllManagedFiles` to say "core managed files" and optionally scope `LC_ALL=C` around Bash `[[ ... =~ ... ]]` range regexes in `.github/workflows/{ci,release}.yml`. (chore/release-bump-specialists, logged Dec 17, 2026, 9:30 PM CST) |
