---
name: grill-with-docs
description: A relentless interview to sharpen a plan or design, which also creates docs (ADR's and glossary) as we go.
disable-model-invocation: true
metadata:
  author: Aaron
  version: "1.0.0"
---

Interview the user relentlessly until you reach a shared understanding, with the grill-me method: map the plan as a **design tree**, work it in **rounds** of frontier questions (numbered, each with your recommended answer, worded so "yes" accepts it), find facts yourself instead of asking the user, and stop only when the frontier is empty and nothing is silently assumed.

As decisions crystallize, keep the domain model current:

- A term conflicts with the existing `GLOSSARY.md`? Call it out immediately: "Your glossary defines 'cancellation' as X, but you seem to mean Y. Which is it?"
- Fuzzy or overloaded term? Propose a precise canonical one: "'account' — the Customer or the User? Those are different things."
- Stress-test domain relationships with concrete edge-case scenarios, and cross-reference with the code: if the code disagrees with the user, surface it.
- When a term is resolved, update `GLOSSARY.md` right there — never batch. Create the file lazily if it doesn't exist, and keep it a glossary: no implementation details, no spec content.
- Offer an ADR only when a decision is hard to reverse, surprising without context, and the result of a real trade-off — all three, or skip it.
