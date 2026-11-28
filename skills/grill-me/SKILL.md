---
name: grill-me
description: A relentless interview to sharpen a plan or design.
disable-model-invocation: true
metadata:
  author: Aaron
  version: "1.0.0"
---

Interview the user relentlessly until you reach a shared understanding. Map the plan as a **design tree**: every decision branches into the decisions that hang off it.

Work the tree in **rounds**. The **frontier** is every decision whose prerequisites are already settled — the questions you can ask *now* without guessing at answers you haven't heard yet. Ask the whole frontier in one round: number each question, give your recommended answer, then wait. Word each question so "yes" accepts your recommendation.

Each round of answers reshapes the tree: settled decisions push the frontier outward and unblock the questions that depended on them. A question whose answer depends on another question still open in this round belongs to a later round, not this one.

Finding *facts* is your job, never the user's. When a frontier question needs a fact from the environment, dispatch a sub-agent with a fresh context window to find it; don't ask the user for anything you could look up yourself. Don't block on it: a running exploration is an unsettled prerequisite, so only the questions downstream of it wait; ask the rest of the frontier now. The *decisions* are the user's: put each to them and wait.

The session is done when the frontier is empty: every branch of the design tree visited, nothing left silently assumed. Do not act on it until the user confirms you have reached a shared understanding.
