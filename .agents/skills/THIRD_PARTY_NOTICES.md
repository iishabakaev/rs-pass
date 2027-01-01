# Third-party skills

Project-owned skills (MPL-2.0): `rust-workspace`, `tauri-shell`, `react-ui`, `feature-workflow`.

Vendored third-party skills. Local edits listed; on update re-copy from upstream, reapply edits, bump commit.

| Skill | Upstream | Commit | License | Local edits |
|---|---|---|---|---|
| `rust-best-practices` | [Apollo Graph](https://github.com/apollographql/skills/tree/6833a904/skills/rust-best-practices) | `6833a904` | [MIT](rust-best-practices/LICENSE) | load one chapter at a time, allow `expect` for bugs (M-PANIC-ON-BUG), omit `missing_docs` and `compatibility` |
| `unsafe-rust-review` | [Google](https://github.com/google/rust-skills/tree/919e49e0/unsafe_rust_review) | `919e49e0` | [Apache-2.0](unsafe-rust-review/LICENSE.md) | — |
| `security-threat-model` | [OpenAI](https://github.com/openai/skills/tree/49f948fa/skills/.curated/security-threat-model) | `49f948fa` | [Apache-2.0](security-threat-model/LICENSE.txt) | — |

Per-developer agent tooling (not vendored): `docs/tech/tooling.md`.

## Excluded from distribution

Omit both directories and all their contents from the public source snapshot and archives. At revision [`063bee94`](https://github.com/vercel-labs/agent-skills/blob/063bee94c3f4df8453406c830b0a7df0f2860278/README.md#license), the README and both skill manifests declare MIT. Neither the source tree nor the two [release archives](https://github.com/vercel-labs/agent-skills/releases/tag/agent-skills-063bee94c3f4df8453406c830b0a7df0f2860278) supply the copyright and permission notice.

| Local directory | Pinned upstream | Local edits |
|---|---|---|
| `.agents/skills/vercel-react-best-practices/` | [react-best-practices](https://github.com/vercel-labs/agent-skills/blob/063bee94c3f4df8453406c830b0a7df0f2860278/skills/react-best-practices/SKILL.md) | Renamed `AGENTS.md` to `RULES.md` and updated its reference in `SKILL.md` |
| `.agents/skills/vercel-composition-patterns/` | [composition-patterns](https://github.com/vercel-labs/agent-skills/blob/063bee94c3f4df8453406c830b0a7df0f2860278/skills/composition-patterns/SKILL.md) | — |

Before including a copy, obtain the original notice covering that revision, preserve it and the full license in the skill directory, then update this list, `.gitattributes` and the [snapshot checklist](../../docs/tech/licensing.md#source-snapshot).
