# Code size limits

No study shows a cliff at a specific line count. Evidence: size is the strongest defect predictor and smaller is steadily better (El Emam et al., TSE 2001/2002); LLM edits fail more on large functions and files (arXiv 2604.23340); agent success drops sharply with patch size (SWE-bench-Live). Numbers below are conventions picked to match that evidence.

| Unit | Soft | Hard | Basis | Enforced |
|---|---|---|---|---|
| Rust function | 60 | 100 | NASA/JPL Power of 10 (~60), 2604.23340 (<56); Clippy default | `clippy::too_many_lines` (hard) |
| Rust file | 600 | 1000 | 2604.23340 (<603); SonarQube file defaults (750 Java / 1000 JS) | review |
| TS function / React component | 50 | 200 | ESLint `max-lines-per-function`, Biome default; SonarJS S138 | Biome `noExcessiveLinesPerFunction` (hard) |
| TS/TSX file | 300 | 1000 | ESLint `max-lines` default; SonarJS S104 | review |
| Change (patch) | 1 feature | — | SWE-bench-Live: success < 10% for patches > 100 lines or 3+ files | review |

- Soft: split before adding more. Hard: lint error; exceed only with `#[expect(..., reason)]` / Biome ignore with reason.
- Split by domain concept, not by kind (`utils`, `helpers`).
- Generated code (bindings, shadcn components) exempt.
- Mock command tables (`ui/src/lib/mock/*`, one entry per backend command) exempt from the soft function limit; the hard limit applies.

## Sources

- El Emam et al., confounding effect of class size: https://neverworkintheory.org/2011/07/07/the-confounding-effect-of-class-size-on-the-validity-of-object-oriented-metrics.html
- Hatton, U-shaped defect curve (retracted 2009): https://leshatton.org/IEEE_Soft_97b.html
- LLM success vs file/function size (C, GPT-4o/Ministral3/Qwen3-Coder; weak): https://arxiv.org/html/2604.23340
- SWE-bench-Live: https://arxiv.org/html/2505.23419
- Power of 10: https://en.wikipedia.org/wiki/The_Power_of_10:_Rules_for_Developing_Safety-Critical_Code
- Clippy: https://doc.rust-lang.org/clippy/lint_configuration.html
- ESLint: https://eslint.org/docs/latest/rules/max-lines, https://eslint.org/docs/latest/rules/max-lines-per-function
- Biome: https://biomejs.dev/linter/rules/no-excessive-lines-per-function/
- SonarJS S138/S104: https://github.com/SonarSource/SonarJS/tree/master/packages/analysis/src/jsts/rules
