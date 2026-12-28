# Invariants

One file per invariant, named by its number: "CLAUDE.md invariant 46", as code and scripts cite it, is
[46.md](46.md). `CLAUDE.md` carries the number and the title of each, by area; the rule, its reasons and what holds it
are here. The texts were moved out of `CLAUDE.md` on 2026-12-28 word for word, so "this file" in a text older than that
means `CLAUDE.md`.

To add one:

1. Take the next number. Write `<number>.md`, opening with `<number>. **The rule in one sentence.**`, then the reasons and
   how it is held today: `(gate: ...)`, `(test: ...)`, `(partly gated: ...)` or `(not enforced)`, the weakest one that is
   true. An invariant with no check, written as though it had one, is worse than an absent invariant.
2. Add `- <number> The rule in one sentence.` under its area in `CLAUDE.md`, the title exactly as in the file.
3. Run `./scripts/invariants-are-indexed.sh`.

[without-a-gate.md](without-a-gate.md): decisions that have no gate yet.
