# What the word VERIFIED covers, paraphrased from CLAUDE.md invariant 58. Each scenario is
# bound to the test that holds it by a `# bound:` line; scripts/feature-bindings.sh requires
# exactly one binding per scenario and a test that exists.

Feature: Nothing in an evidence pack goes unread, and both verifiers hold the same rules

  Scenario: A forged pack is refused for the rule it breaks, and an honest one is not
    Given random packs, some altered, with the roots recomputed to hide it
    When the verifier reads them
    Then it names exactly the checks the rules say, and accepts the packs the rules allow
    # bound: the_verifier_names_exactly_the_checks_the_rules_say

  Scenario: A record with bytes no journal writes is not a record
    Given a record with bytes after its last field, a padded number, or a presence byte of 2
    Then it does not decode, and the pack that holds it is broken
    # bound: a_record_is_read_whole_or_not_at_all

  Scenario: The second opinion is held to the same rules
    Given the same random packs
    When the Python verifier reads them
    Then its verdict is the one the rules give
    # bound: the_python_verifier_reaches_the_same_verdict
