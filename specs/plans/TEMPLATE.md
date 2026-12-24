# Implementation Plan: [Feature Name]

- **Spec**: specs/[feature_slug].md
- **Branch**: spec/[feature_slug]
- **Status**: Draft | Approved | In progress | Complete

> This file is local-only and must never be committed. It is covered by `specs/plans/*.local.md` in `.gitignore`.

## Open Questions
Every question raised during planning or execution is recorded here. Blocking questions must be resolved before any task they block starts.

| ID | Question | Blocks | Status | Resolution |
|----|----------|--------|--------|------------|
| OQ-01 | [Question] | T-03 | open / resolved / accepted-risk | [Answer and date, or reason for accepting the risk] |

## Stage 1: [Stage name]
**Commit boundary**: [one commit for this stage | one commit per task | other, stated]
**Design decisions**: [Judgment calls and their reasoning. Omit if the stage is purely mechanical.]

Tasks:
- [ ] T-01: [Task]
- [ ] T-02: [Task]

## Stage 2: [Stage name]
**Commit boundary**: [...]
**Design decisions**: [...]

Tasks:
- [ ] T-03: [Task]

<!-- Add as many stages as the work needs. Task IDs keep counting up across stages. -->

## Final Stage: Review & Merge
**Commit boundary**: N/A, no code changes in this stage

Tasks:
- [ ] T-nn: Completeness review against the spec's Acceptance Criteria
- [ ] T-nn+1: Security review of the full branch diff
- [ ] T-nn+2: Merge decision (local merge / PR / hold) confirmed with the user
