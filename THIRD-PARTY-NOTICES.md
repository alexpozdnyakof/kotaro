# Third-party notices

kotaro does not copy source code from the projects below. They were read as design references
and the ideas were reimplemented from scratch. Where an idea is a direct counterpart, the
source is named so that credit and licensing are clear.

| Project | License | What informed kotaro |
|---|---|---|
| Grok Build (xAI) | Apache-2.0 | Compaction thresholds and flow (compact model, stripping tool results before summarizing, wall-clock budget), command classes and deny-wins rules, sandbox profiles (`workspace`, `read-only`, `strict`), the observation that macOS Seatbelt does not block child-process network access. |
| opencode | MIT | Layered configuration (global plus project), skills loaded from directories. |
| pentestcode | MIT | Shape of security-oriented tool classes. |
| ARTEX | AGPL-3.0 | Ideas only (evidence tied to traffic, budgets, treating tool output as untrusted, an egress layer). No code was taken, because doing so would make this project AGPL. |
| Claude Code | proprietary | The `SKILL.md` file format (frontmatter with `name` and `description`) and the progressive-disclosure approach. |

Rust dependencies are listed in `Cargo.lock`; each carries its own license (mostly MIT or
Apache-2.0). `rusqlite` bundles SQLite (public domain).
