# Invariants

One file per invariant, named by its number: "CLAUDE.md invariant 56", as code and scripts cite it, is
[56.md](56.md). `CLAUDE.md` carries the number and the title of each, by area; the rule, its reasons and what holds it
are here. The texts were moved out of `CLAUDE.md` on 2026-12-28 word for word, so "this file" in a text older than that
means `CLAUDE.md`.

To add one:

1. Take the next number. Write `<number>.md`, opening with `<number>. **The rule in one sentence.**`, then the reasons and
   what holds it today: `(gate: <path>)`, `(test: <name>)` or `(not checked)`.
2. Add `- <number> The rule in one sentence.` under its area in `CLAUDE.md`, the title exactly as in the file.
3. Run `./scripts/invariants-are-indexed.sh`.

[without-a-gate.md](without-a-gate.md): what is a gate, and what is still only a sentence.
