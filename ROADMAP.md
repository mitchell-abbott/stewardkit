# StewardKit Roadmap

StewardKit follows a rolling release model:

- **`main`** tracks the latest stable release (`v2.0.0`).
- **`release/next`** queues reviewed changes for the next upcoming release.

Milestones, sequencing, and scope below reflect our current direction and may evolve based on real-world usage and community feedback.

## Upcoming — `v2.1.0`

### 38-Domain SDLC Specialists, Model/Effort Tier Routing, & `/swarm` Playbooks *(merged to `release/next`)*

Expanded specialist routing across the full software development lifecycle (including the on-demand `auditor` role) with configurable 4-tier model and 4-level effort recommendations, personal and local multi-vendor `tier_map` overrides, tailored `coordinator` guidance, seven named `/swarm` SDLC presets, and conditional `verifier` and `release-manager` sweep gates.

### Architect-First Planning & Design Workflow *(merged to `release/next`)*

Structured upfront design, invariant modeling, and architecture review before implementation begins—helping teams catch boundary and design flaws early while keeping diffs smaller and easier to verify.

### Holistic Friction & Workflow-Profile Audit *(planned for `v2.1.0`)*

A comprehensive review across StewardKit's guardrails, hooks, CLI ceremony, and `light` / `standard` / `strict` workflow profiles to remove unnecessary blocking and keep every profile faithful to its intended level of rigor.

## Next — Documentation & Onboarding Experience

### README & Documentation Redesign + Docs Site

A full rework of the front-door `README.md` and reference documentation into a clearer, progressive-disclosure experience—evaluating a dedicated GitHub Pages documentation site so new users can get started quickly while keeping deep references easy to browse.

## Future — Deeper AST Analysis & Language Expansion (`v2.2.0`+)

### Tree-Sitter / AST Parser Evaluation (`CGO_ENABLED` Revisit)

Evaluating vetted native AST parsers (such as `go-tree-sitter`, subject to careful dependency vetting and explicit approval) to replace remaining lightweight scanners with true multi-language syntax trees.

### GDScript Promotion (Language #28)

Promoting GDScript to a full first-class canonical language adapter with full registry parity alongside the existing supported languages.

### Structured Markers & Heuristic Modernization

Replacing remaining English-prose heuristics with deterministic structured markers and revisiting previously hand-rolled detectors once AST parser support is evaluated and lands.

---

For current configuration options and CLI usage, see [docs/configuration.md](docs/configuration.md). For architecture details, see [docs/how-it-works.md](docs/how-it-works.md). For release history, see [CHANGELOG.md](CHANGELOG.md).
