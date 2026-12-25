#!/usr/bin/env bash
# CI runs the test suite as parts, side by side. This reads the split, without
# compiling or running a test, and refuses one that could lose some:
#
#   1. every workspace member is selected by exactly one part, and a part selects
#      whole packages only, so no `--lib` or `--test` filter can drop the doc
#      tests or an integration target;
#   2. the matrix in ci.yml lists exactly those parts and hands each to the run;
#   3. `gate (debug profile)`, the job branch protection requires, waits for every
#      debug job, always runs, and accepts `success` from each and nothing else;
#   4. the README step there is given one record per part.
#
# What actually ran is checked at run time, when the records are counted.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

parts=$(./scripts/suite-parts.sh list) || parts=""
selections=""
for part in $parts; do
  words=$(./scripts/suite-parts.sh args "$part" | tr '\n' ' ') || words=""
  selections="$selections$part $words"$'\n'
done

SELECTIONS="$selections" python3 - <<'PY'
import os, re, sys

problems = []
def note(m):
    problems.append(m)

def read(p):
    try:
        return open(p).read()
    except OSError:
        note("%s is not there, so nothing was measured" % p)
        return ""

# 1. the parts against the workspace
m = re.search(r"(?ms)^members\s*=\s*\[(.*?)\]", read("Cargo.toml"))
members = []
for path in re.findall(r'"([^"]+)"', m.group(1) if m else ""):
    n = re.search(r'(?m)^name\s*=\s*"([^"]+)"', read(path + "/Cargo.toml"))
    if n:
        members.append(n.group(1))
    else:
        note("workspace member %s has no package name this check can read" % path)
if not members:
    note("no workspace member was found, so nothing was measured")

selected = {}
for line in os.environ["SELECTIONS"].splitlines():
    if not line.strip():
        continue
    part, *words = line.split()
    whole, named, excluded = False, [], []
    i = 0
    while i < len(words):
        w = words[i]
        if w == "--workspace":
            whole = True
        elif w in ("-p", "--exclude") and i + 1 < len(words):
            (named if w == "-p" else excluded).append(words[i + 1])
            i += 1
        else:
            note("part %s passes `%s` to cargo, and a part may only choose whole packages" % (part, w))
        i += 1
    for c in named + excluded:
        if c not in members:
            note("part %s names %s, which is not a workspace member" % (part, c))
    chosen = [c for c in members if c not in excluded] if whole else [c for c in members if c in named]
    if not chosen:
        note("part %s selects no crate" % part)
    selected[part] = chosen
if not selected:
    note("suite-parts.sh names no part, so nothing was measured")
for c in members:
    homes = [p for p, cs in selected.items() if c in cs]
    if not homes:
        note("%s is in no part, so CI would never run its tests" % c)
    elif len(homes) > 1:
        note("%s is in %d parts (%s), and every test runs once" % (c, len(homes), ", ".join(homes)))

# 2 to 4. the workflow, comments left out
ci = "\n".join(l for l in read(".github/workflows/ci.yml").splitlines() if not l.lstrip().startswith("#"))
ci = ci.split("\njobs:\n", 1)[-1]
heads = list(re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):$", ci))
jobs = {h.group(1): ci[h.end(): heads[i + 1].start() if i + 1 < len(heads) else len(ci)] for i, h in enumerate(heads)}
if not jobs:
    note("no job was found in ci.yml, so nothing was measured")

split = jobs.get("debug-tests", "")
matrix = re.search(r"(?m)^        part: \[([^\]]*)\]$", split)
listed = sorted(x.strip() for x in matrix.group(1).split(",")) if matrix else []
if listed != sorted(selected):
    note("the matrix in ci.yml lists %s and suite-parts.sh has the parts %s" % (listed, sorted(selected)))
if "TRAILRYX_SUITE_PART: ${{ matrix.part }}" not in split or not re.search(r"(?m)^        run: \./scripts/suite\.sh$", split):
    note("the matrix job does not run scripts/suite.sh with its own part")
if re.search(r"(?m)^        (include|exclude):", split):
    note("the matrix job adds or removes entries with include or exclude")

verdict = jobs.get("gate", "")
if not re.search(r"(?m)^    name: gate \(debug profile\)$", verdict):
    note("no job `gate` is named `gate (debug profile)`, the check branch protection requires")
others = [j for j in jobs if j not in ("gate", "release-gate", "coverage")]
needs = re.search(r"(?m)^    needs: \[([^\]]*)\]$", verdict)
needed = [x.strip() for x in needs.group(1).split(",")] if needs else []
if not re.search(r"(?m)^    if: always\(\) && ", verdict):
    note("`gate (debug profile)` does not always run, and a skipped job passes branch protection")
test_line = re.search(r"(?m)^          (\[ .* \])$", verdict)
terms = test_line.group(1).split(" && ") if test_line else []
for j in others:
    if j not in needed:
        note("`gate (debug profile)` does not wait for %s" % j)
    var = re.search(r"(?m)^          ([A-Z_]+): \$\{\{ needs\.%s\.result \}\}$" % re.escape(j), verdict)
    if not var or '[ "$%s" = "success" ]' % var.group(1) not in terms:
        note("`gate (debug profile)` does not require success from %s" % j)
record = re.search(r"(?m)^          TRAILRYX_SUITE_RECORD: (.*)$", verdict)
for part in selected:
    if not record or "trailryx-suite-record-%s.txt" % part not in record.group(1):
        note("the README step is not given the record of part %s" % part)

if problems:
    print("\n".join(problems))
    sys.exit(1)
print("%d crates, %d parts, each crate in one; %d jobs behind gate (debug profile)" % (len(members), len(selected), len(others)))
PY
