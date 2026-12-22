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
    Then it does not decode
    # bound: a_record_is_read_whole_or_not_at_all

  Scenario: The verifier reads a record as the journal wrote it
    Given records the journal's own writer made, in either body version
    Then the verifier reads the same record out of the same bytes
    # bound: the_verifier_reads_a_record_as_the_journal_wrote_it

  Scenario: A new record body is a new pack version
    Given a verifier that knows two body versions
    Then the version of the pack has to move with a third
    # bound: the_pack_version_moves_with_the_record_body

  Scenario: The second opinion is held to the same rules
    Given the same random packs
    When the Python verifier reads them
    Then its verdict is the one the rules give
    # bound: the_python_verifier_reaches_the_same_verdict
