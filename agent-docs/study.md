# v1.0.0 study notes

Tracked (not in `docs/`). Baseline for the 0.17.0 → 1.0.0 plan.

## Baseline (Phase 0.1)

- `cargo test --locked`: 759 unit + 241 e2e + 7 docs, all green.
- `cargo clippy --locked --all-targets -- -D warnings`: clean.
- `cargo fmt --check`: clean.

## Unnecessary things (Phase 1)

- `cargo machete` (v0.10.1): **no unused dependencies**. Nothing to remove.
- Dead code: none found; the single `unreachable!` in `main.rs` is real control
  flow (hook handled earlier). Phase 1 is a no-op.

## README "Scope and limits" vs code

- README L186 and L610 promise that Maven **profiles** and **multi-module local
  parents** are *not* resolved. That is the one documented roadmap gap, and the
  target of Phase 2B.
- README L219 already lists Maven coverage as "Basic" (advisories, versions,
  `plan maven` POM trees). Honest.

## Maven reactor / profiles surface (Phase 2B)

- `src/maven_plan.rs` (924 lines):
  - `Model` (L44): name/version/parent/deps/properties/dependencyManagement.
    No `profiles`, no `modules`, no `relative_path`.
  - `parse_model` (L158), `finish_model` (L397) builds the effective model
    (parent chain, child-wins properties, BOM imports).
  - `plan` (L511) resolves a coordinate; `plan_pom` (L753) reads a local
    `pom.xml`, fetches parent/BOMs but never the project itself.
- CLI: `Command::Plan { ecosystem, package, json }` — no `--profiles`/`-P`/`-D`.

## Gaps to fix (Phase 2A, cross-checked)

- None found beyond the Maven item: the rest of README/AGENTS traps matched
  code in this pass. Re-verify at 2A.

## Decisions to record when reached

- Maven profile activation: JDK activation reported `not checked` (no JVM).
- Reactor: exact versions only; no version ranges (unchanged limit).
