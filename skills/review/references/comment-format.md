# Comment Format

How the review reads on GitHub. Captions and body text follow one language — the repo's review history decides which; no mixed sentences, scan before posting. How you reviewed stays out of the published text.

## Verdict line

Right after the human summary, never folded:

- `✅ APPROVE — 0 blocking / 0 major`
- `🔴 CHANGES REQUESTED — N blocking / M major`
- `💬 COMMENT — 0 blocking / 0 major` — only when the user chose comment over approval; the word approve appears nowhere in a comment review.

Severity marks: 🔴 blocking, 🟡 major, 🔵 minor, ✅ nit.

The human summary above it is one or two plain sentences — conclusion plus one reason, a human reviewer's voice, no severity tags, no lens names.

- Good: "Mostly names and comments; nothing functional. A few variables don't match their return type — worth a quick pass."
- Bad: "Minor — maintainability: seven names violate snake_case, see the evidence matrix below." (That is the index talking, not the summary.)

## Body — pass tier (0 blocking / 0 major)

```markdown
<one or two plain sentences>

✅ APPROVE — 0 blocking / 0 major

<details>
<summary>📋 <caption: items worth noting></summary>

- 🔵 minor — <one-line topic> (<file:line>): <one-line impact>
- ✅ nit — <one-line topic> (<file:line>): <one-line note>
- Verified: <one line — the checks that ran>
</details>
```

Zero findings: omit the `<details>` block entirely. The verdict line ends the body.

## Body — changes tier (blocking or major present)

```markdown
<one or two plain sentences>

🔴 CHANGES REQUESTED — N blocking / M major

<details>
<summary>📋 <caption: review index and additions></summary>

- 🔴 blocking — <one-line topic> (<file:line>; see the line comment)
- 🟡 major — <one-line topic> (<file:line>; see the line comment)
- 🔵 minor — <full text, only for a finding with no line anchor>
- Verified: <one line>
</details>
```

Index entries never restate the evidence, trigger, or impact of a finding that already lives on a line. Only a finding with no diff anchor, one that doesn't go inline at its severity, or a PR-level finding gets its full text once, in the body.

## Line comments

Blocking and major: one dense paragraph — severity, evidence, trigger, impact. No fix, no should, no corrected snippet. At most 20 across the review, the ones that matter. Minors in the same file merge into one file-level comment. Anchor with `path`, `line`, and `side`.

## Saved document (`--save`)

Only when asked. Committed to the PR head locally; push is a separate authorization. Same three-part shape, verdict never folded:

```markdown
---
pr: <N>
title: <title>
author: <author>
base: <base ref>
head: <head ref>
stats: { additions: A, deletions: D, files: F }
labels: [...]
review_date: <date>
reviewer: <who reviewed>
---

# PR #<N> Review — <title>

## Summary

<one or two plain sentences: the conclusion and the merge direction>

✅ APPROVE — 0 blocking / 0 major

<details>
<summary>📋 <caption: detailed review, or items worth noting></summary>

<changes tier: the lens-by-lens matrix, the finding list, the merge suggestion>
<pass tier: one line per finding, plus the validation line>
</details>
```

## Briefing to the user

In the conversation, not on GitHub:

```markdown
📋 PR #<N> review complete

| Lens | blocking | major | minor | nit |
| --- | --- | --- | --- | --- |
| Security | 1 | - | - | - |
| Correctness | - | 2 | - | - |
| ... | | | | |
| Total | X | Y | Z | W |

Merge suggestion:
- [APPROVE]: 0 blocking, 0 major
- [REQUEST_CHANGES]: blocking or major present (list them)
- [COMMENT]: only minor or nit, approval not requested

Posted to: https://github.com/<owner>/<repo>/pull/<N>
```

Every caption marked `<caption: …>` localizes to the review's language. The emoji, the em dash, and the structure stay.
