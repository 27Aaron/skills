# Settlement

Freeze, handoffs, and how a conclusion settles. Read when the artifact must be frozen mechanically, when the separate pass runs, or when a claim needs an independent look.

## Freeze block

Declare in the handoff when the freeze must be mechanical:

```text
review_stage: design | final | verification
review_policy: read-only
artifact_root: /absolute/path/to/the/worktree
artifact_revision: <commit SHA, or a hash of the diff>
```

- **design** — an observation that could change the direction of the implementation. It is a pre-coding dependency: it does not edit the artifact before settlement.
- **final** — bound to the frozen revision. An edit to the artifact invalidates even an old review or gate; re-judge against the new revision.
- **verification** — checking that a claim about the frozen revision holds.

The whole observation tree — you, plus any second look you spawn — inherits one epoch. Reopen only for a new valid rebuttal, a new risk dimension, or a change to the artifact. Observers stay read-only on the artifact but may write temporary reproducers outside it.

## Discovery handoff

For the separate simplicity / language-semantics pass. It gets range and entry, never your conclusions:

```text
[SCOPE]
PR #<N>
review_mode: perspective-discovery
review_worktree: <path>
review_head_sha: <full 40-char SHA>
target_language: <from the manifest or the diff>
changed_paths_or_symbols: <range or entry symbols only — no main-thread conclusions>

[PERSPECTIVE]
Native semantics and idiom of the target language, accidental complexity,
repeated change, coupling boundaries. Principles (KISS/DRY/SOLID/YAGNI/LoD)
are search lenses; deviation from one is not itself a finding.

[EVIDENCE-SURFACE]
Independently read the diff, full implementations, callers and callees,
related tests, and project contracts. Do not read the review draft, prior
comments, the known list, other observers, or the parent's reasoning.

[ENTRY-POINT]
Start from changed_paths_or_symbols; extend to the direct dependency
boundary as the evidence requires.

[CONSTRAINTS]
- Language semantics, project contracts, and security boundaries outrank
  cross-language principles.
- Simplicity must not weaken security, validation, error handling, or
  necessary domain complexity.
- Duplication needs a shared reason to change; similar text alone is not
  an abstraction.
- No severity, no fixes. Insufficient evidence goes to context_insufficient,
  not a padded finding.
- Read-only; no publishing; no further sub-agents.

Output only:
candidates: [{id, lenses, mechanism, evidence: [{path, line, fact}],
              applicability, impact, counterevidence}]
context_insufficient: [{question, searched}]
```

Every candidate is re-read in the source by the reviewer before it becomes a finding. The pass itself is never published.

## Claim handoff

For verifying a specific claim, or covering a gap that would change the conclusion. It may be shown the exact claim, never asked to confirm yours:

```text
Goal and contract: <the user's goal, the applicable constraints, and where
  they come from; old findings do not exhaust acceptance>
review_stage: verification
review_policy: read-only
artifact_root: <absolute path>
artifact_revision: <SHA or diff hash>
Perspective or claim: <the exact claim, or the uncovered semantic direction>
Materials and entry: <the change, related full implementations, callers>
Constraints: do not edit the artifact; do not publish; read facts
  independently; do not read other observers' arguments
Return: per claim, mechanism / contract / impact with status and evidence,
  plus any unknown that affects the current conclusion
```

Return shape:

```yaml
claims:
  - id: <claim id>
    mechanism: {status: confirmed|disputed|unknown, evidence: "..."}
    contract:  {status: confirmed|disputed|unknown, evidence: "..."}
    impact:    {status: confirmed|disputed|unknown, evidence: "..."}
    rebuttal: "<the author's most likely rebuttal>"
```

## Settling

- Within a layer only; no cross-layer voting. A rebuttal from the code or the docs is not outvoted by numbers.
- Headcount is not verification. Same-family agreement adds no independence; a cross-family read counts only when the request actually routed to another family, not because a tool was named that way.
- An unknown that touches what this change promises: get the evidence or narrow the claim. Don't ship a major while a layer is disputed or unknown.
- Approve on a reason this revision meets the goal and the constraints — not on closed old findings, green tests, or a finished agent. The must-fix items in the body match the verdict line.
- The revision or the contract changes mid-review: re-check only what that change invalidates. An author update makes old comments clues — compare the delta, re-judge the new behavior, dependencies, and public interface against the original constraints; a full-repo re-review is not owed.
