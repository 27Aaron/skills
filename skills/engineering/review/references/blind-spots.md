# Blind Spots

Directions where review attention systematically fails, each with the case that established it. They are directions, not a checklist — reasoning is the main force, this map covers the known blind spots, and a spot outside the map is still worth reporting.

## The two anti-patterns

- **A — assertion from impression (PR#26).** A major finding from remembered library behavior: "ClickHouse naive datetime parses in the server timezone." The column was `DateTime64(3,'UTC')`, two minutes away in migrations.rs. → the evidence gate: look it up, cite it, or downgrade.
- **B — single-dimension false confidence (PR#2984).** Evidence was taken, but the wrong property: the call chain exists, the unwrap terminates — while the callee's early return, its write to shared state, and the dispatch semantics went unread. More hidden than A, because the act of checking anesthetizes. → the counterargument test, and a second look.

## Map

| Blind spot | Symptom (case) | Countermeasure |
| --- | --- | --- |
| Depth | Stopped at `healthCheck → provider.HealthCheck`; never read `check()`'s `if len(proxies)==0 return` (PR#2984) | Read the callee's body; counterargument question 2 |
| Writes | Proved Unwrap doesn't dereference; missed `findAliveProxy`'s `f.selected=""` store (PR#2984) | Trace assignments to external state |
| Language semantics | Suggested a `GroupBase` helper; Go embedding binds statically and skips the `URLTest` override (PR#2984) | Counterargument question 3 |
| Confidence | Claimed "two bugs correctly fixed" with no tool output behind it (PR#2984) | Demand the output and `file:line` |
| Breadth | The visible surface covered; the deep semantics not | The map plus a second view |
| Cargo-cult | A best practice whose premise (scale, churn, domain) isn't met | The framework three questions |
| Undocumented departure | Laziness sold as an architecture decision | Search ADR / comment / PR body / design doc |
| Essential vs accidental | Domain complexity dismissed because the code looks like CRUD | Read the domain logic before grading |
| Direction of the system | The patch is locally right and splits the system | Does this change make the system more consistent or more split |
| Default posture | Production retries demanded of a local tool — or slacking read as rigor | Read the project's quality bar first |
| Exactly once | GSO use-after-send; three drop branches missing the pool return, buffers lost forever | Enumerate every produce, consume, and discard site including error and close paths; after ownership moves, don't touch |
| The other tree | The panic rooted in the quic-go fork's `sendPacketsWithGSO`; the first search only covered the outbound layer | Read the `replace` declarations; grep the fork; a fork finding cites fork source |
| Self-grading | The rationale written by the same model that wrote the experience; the trust plane self-declared; the hit rate self-reported | Ask who judges "met", and whether that judge is the judged; require a cross-family attack or a replayable evidence channel |

## Heuristics

- **Lazy-handshake deadlock.** All four must hold: the request is delayed to the write path; the read path doesn't drive the request; the relay polls the write direction only when the client already has data; there is no idle timeout. Server-first protocols where this bites: SMTP, FTP, IMAP, POP3 banners. SSH and RDP are client-first (version string, X.224) — don't cite them as server-first.
- **Port of a reference.** Check the protocol's own implementation, not just the repository being copied. A faithful port can port the reference's bug.
- **Sandbox and container args.** Measure with an actual `stat`, not from parameter order: `--perms` can affect only the next operation; `--dir` can be a no-op on an existing path; under a single-uid namespace 0755 vs 0700 can make no readability difference.
- **Minimal failing test.** A suspicious behavior gets a test that can fail, testing behavior rather than implementation. A stub that doesn't mirror the real semantics hides the bug it should catch.
- **One empty search is not absence.** A search tool returned empty for a path it can't see; the reviewer concluded the file didn't exist, created a duplicate, and invented a dangling-references crisis. Re-verify a load-bearing "it's not there" by another path or tool.
