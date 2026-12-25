# Working on Trailryx

Part of the [Trailryx README](../README.md).

## Fuzzing, without a nightly compiler or a corpus nobody can replay

Every parser here reads bytes somebody else wrote: an agent's telemetry, a timestamp
authority's answer, an object fetched from a bucket, a pack handed to a verifier.
Somebody who wants this store to lose records will send it bytes, and one of those
functions is what the bytes reach first.

The usual answer is `cargo-fuzz`, which needs a nightly compiler and produces a
corpus that lives in one directory on one machine. This project already had the
better half of that machinery: a seeded generator whose whole purpose is that a
failure is **a number somebody else can rerun**. So the fuzzer is that generator
pointed at sixteen targets, and it runs in the gate, which a nightly-only tool
cannot. Two of them hold more than "does not panic": the P-256 verifier and the
agent-token verifier must accept nothing but the exact bytes of their corpus, so a
mutated signature, token or proof that verified would fail the run.

Most of the value is not in random bytes, which any parser rejects at its first
field. It is in mutating something valid: flip a bit, truncate anywhere, replace a
byte, append rubbish, repeat a chunk to make plausible nesting. That produces input
which is valid right up until it is not, which is where length fields and depth
limits live.

**The measurement that keeps it honest** is how many inputs each target *accepts*. A
suite whose inputs all die at byte one runs fast and proves nothing, and that is
exactly what the first version did: several targets accepted nothing, because their
corpora were made of zero bytes. With real corpora built from the project's own
encoders, most of the sixteen now reach past the first check. The two that do not are
the timestamp token and the evidence pack, whose valid inputs need an authority and a
sealing run respectively; they are exercised for rejection only, and the number is
printed so that stays visible.

## Working on it

```bash
git config core.hooksPath .githooks   # once
```

Relative on purpose: it then resolves inside whichever worktree git runs in. If you
use `git worktree`, `git config --worktree --get core.hooksPath` should answer with
nothing, and `git config --worktree --unset core.hooksPath` if it does not. An
absolute value there runs a different checkout's hook against your tree.

`.githooks/pre-push` runs twenty-eight checks and refuses the push if any fails:
formatting, clippy with warnings as errors, the tests, a standalone build of the
substrate crate, a zero-dependency check on every crate outside the SQL facade, a
build and test of the core with the facade absent, an `unsafe` check, every temp path
a test builds, whether anything removes them again, whether a test can wait without a bound, whether any crate
builds more than one integration-test binary, the
shortcut that lets a push of nothing but deletions run no check at all, the count of these checks against what CI runs, that the parts CI splits the tests into are together the whole suite, every scenario in `features/` bound to a
test that exists, every field of every configuration struct against the code meant to read it, the determinism
criterion, the published seed corpus, the two verifiers agreeing on the same packs, a
reproducible build of the verifier from two different paths, the TLS build of the HTTP
client, the FIPS 140-3 build of the cryptographic provider, every parser against
hostile bytes, every number the README and [`components.md`](components.md) state about the
repository, that no pipe ends in a grep that leaves early, the surface `compat/1.0.json` says this repository's 1.0 will freeze,
a 200-seed durability sweep, and the advisories. How long that takes,
measured rather than remembered, is in [`VALIDATION.md`](../VALIDATION.md).

The check after them runs in CI only: it breaks each check above on purpose and requires the failure, since a check that has quietly stopped catching anything looks exactly like a check with nothing to catch. It cannot run from the hook, because one of its cases rewrites `.githooks/pre-push` and bash reads a script as it executes it.

The one about the FIPS build was added on 7 August 2026 and closes a gap of the same
shape as the configuration one below. `Vault::new` refuses any cipher and key source
that answer `is_validated() == false`, and both answer `cfg!(feature = "fips")`, so
that feature is not an optional extra: it is the only configuration in which this
store may be used at all. No script, hook step or CI job had ever compiled it. On a
machine without CMake and Go the check says out loud that it skipped, the way the
advisory check does when `cargo audit` is absent; CI has the toolchain and is told it
may not skip.

The one about configuration fields was added on 5 August 2026, for a bound on the
SQL port's live connections that was declared, documented with the reason it
mattered, and read by nothing. Lowering it did exactly nothing, and that is worse
than the field not existing: an absent limit is a gap somebody can see, while a
declared one with a paragraph beside it reads as a mitigation already applied.

The one about numbers is the least glamorous and the most useful. An audit of the README on 30
July 2026 found six crate test counts that had drifted as tests were added, a
dependency figure behind the facade that no reading of the tree reproduced, and a
description of the verifier's token reader that was off by a factor of two. None of
them was false when it was written, which is the whole problem: a number in a README
is a claim with no owner. So the badge, the totals and every row of the crate table
are now checked against what the suite actually runs, and the push fails when they
disagree.

Since 6 August 2026 it also reaches off the page. The dependency figure in
[`components.md`](components.md) is
stated in four other places, and the copies are where it rotted: a doc comment in the
facade said "two hundred and forty-three" for six days after the README had been
corrected, because the README had a gate and the doc comment did not. No other tracked
file may now state a dependency count of its own, and a sentence recording what the
figure used to be has to be declared as history and say when, the same way a silenced
advisory has to carry a reason that is re-derived rather than remembered.

`.github/workflows/ci.yml` runs the same checks, so a green push
is a green pull request. The advisory check was CI-only until 4 August 2026, and
that gap cost exactly what a gap like that costs: fifteen green checks on a laptop
and a red gate on the runner. It is one file now, `scripts/audit.sh`, and the half
of it that needs the network says so when it skips rather than turning every push
into a round trip. It keeps a guard that skips every job while the repository
is private, because Actions minutes are metered there and free here. The repository
went public on 30 July 2026 and the condition released itself, which is why it was
written as a condition rather than as a note to remember. It stays because it works
in both directions.
