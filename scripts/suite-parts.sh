#!/usr/bin/env bash
# The parts CI splits the test suite into. Compiles nothing: `suite.sh` asks
# here which packages to hand cargo, and `suite-parts-cover-every-test.sh` asks
# whether the parts are together the whole workspace.
#
#   ./scripts/suite-parts.sh list        the part names
#   ./scripts/suite-parts.sh args PART   the packages of one part, one word a line
#
# `trailryx-sql` is the only crate that builds DataFusion, and that build is most
# of a cold run. A part is a choice of whole packages and nothing narrower, so
# lib, bin, integration and doc tests of a chosen package all run. `rest` is
# written as the workspace minus the other parts, so a new crate lands there by
# itself.
set -uo pipefail

case "${1:-}" in
  list) printf 'sql\nrest\n' ;;
  args)
    case "${2:-}" in
      sql) printf '%s\n' -p trailryx-sql ;;
      rest) printf '%s\n' --workspace --exclude trailryx-sql ;;
      *)
        printf 'no suite part named %s\n' "${2:-}" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    printf 'usage: %s [list | args PART]\n' "$0" >&2
    exit 2
    ;;
esac
