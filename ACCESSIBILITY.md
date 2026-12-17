# Accessibility Statement

## Our Commitment

StewardKit is committed to making its CLI, documentation, templates, and contribution workflows accessible to all developers, including screen-reader users, keyboard-only users, and people using assistive technologies or high-contrast terminals.

## Accessibility in StewardKit

We design and maintain StewardKit with practical accessibility support across both the CLI and repository documentation:

- **Machine-readable `--json` output:** CLI subcommands—including `config`, `check-tests`, `check-bar`, `doctor`, `sweep-prep`, `skills`, `findings`, `nits`, `check-delivery`, `cleanup`, `sync`, and `init --detect`—provide structured `--json` output so screen readers, assistive tools, and automation scripts do not depend on visual table formatting.
- **Plain-text semantic labels and exit codes:** Terminal output uses explicit text status labels (`PASS`, `WARN`, `FAIL`, `INFO`) and standard process exit codes rather than relying on color, ANSI escape sequences, or visual symbols alone.
- **Accessible Markdown documentation:** Repository guides and templates follow a clear heading hierarchy, use descriptive link text, explain architecture and workflows in plain text rather than diagram-only visuals, and include meaningful alt text on any visual assets.

## Feedback & Reporting Accessibility Barriers

If you encounter an accessibility barrier in the `stewardkit` CLI, documentation, or contribution templates, please report it by opening an issue via [GitHub Issues](https://github.com/mitchell-abbott/stewardkit/issues/new/choose).

To help us reproduce and fix the issue quickly, please include:

- A description of the barrier and its impact
- The affected CLI command or documentation page
- Your operating system and terminal emulator (or browser)
- The assistive technology or accessibility settings used (if applicable)
