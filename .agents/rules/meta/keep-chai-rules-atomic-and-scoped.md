---
name: crosvm-meta/keep-chai-rules-atomic-and-scoped
description: "When adding or editing .agents/rules/*.md or agentic_review in DIR_METADATA/COMMON_METADATA, keep each rule atomic, grounded in real crosvm APIs, and narrowly triggered."
rubric: design
severity: should_fix
---

**Rule.** Each rule under `.agents/rules/` must enforce a single atomic invariant checkable from a
diff, name real crosvm APIs without invented symbols, and include a `- **Do not flag**:` guard.
Frontmatter must provide `name` (`<area>/<slug>`), a concise `description` stating when the rule
applies (quoted if it contains `#`), `rubric`
(`safety|correctness|testing|design|readability|change_scope`), and `severity`
(`blocking|should_fix|nit`), followed by a single-paragraph Why rationale (at most 2000 bytes). Each
`agentic_review` `capability_groups` entry in `DIR_METADATA` or a `COMMON_METADATA` mixin must use
the narrowest effective `path_expression`, `path_expression_exclusion`, and `content_patterns`, and
must not duplicate checks enforced by `tools/presubmit` or `clippy`.

**Why.** ChAI triages rules by `description`, extracts only the first Why paragraph for Gerrit
findings, and drops provenance for invalid `name` values; multi-topic or loosely triggered rules
waste review budget and create false positives on unrelated CLs.

- **Do not flag**: Skills under `.agents/skills/*/SKILL.md`; `DIR_METADATA`/`COMMON_METADATA` edits
  outside `agentic_review`.
