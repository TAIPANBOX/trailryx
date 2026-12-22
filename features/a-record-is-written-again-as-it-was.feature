# A record written out again keeps the bytes its chain link covers, paraphrased from
# CLAUDE.md invariant 59. Each scenario is bound to the test that holds it by a `# bound:`
# line; scripts/feature-bindings.sh requires exactly one binding per scenario and a test
# that exists.

Feature: A history an older build began stays whole wherever it is written again

  Scenario: An evidence pack over an older history verifies
    Given a journal begun by a build that wrote the first body version
    And carried on by this one, in the same file and in the next
    When it is sealed and packed
    Then both offline verifiers say VERIFIED and count every record
    # bound: both_verifiers_accept_a_history_an_older_build_began

  Scenario: An older segment comes back from the object store
    Given a sealed segment whose first records are in the first body version
    When it is published and fetched again
    Then it is the segment that was published
    # bound: a_segment_an_older_build_chained_comes_back_from_the_store

  Scenario: An object nobody could read back is not published
    Given a segment with a record that is not the one its link was made over
    When it is published
    Then it is refused and nothing is written to the store
    # bound: a_segment_that_could_not_be_read_back_is_not_published

  Scenario: An honest peer with an older history is not called broken
    Given a replicated run chained in the first body version, whole or in part
    Then it is accepted at the head the sender holds
    # bound: a_run_an_older_build_wrote_is_accepted

  Scenario: The next run settles what the last record could not say
    Given a history cut into two runs at any point, in any mix of body versions
    Then the second run continues the first
    # bound: the_next_run_settles_the_version_the_last_one_ended_in

  Scenario: An older record altered on the way is still refused
    Given a run in the first body version with one record changed
    Then it is refused at the record after it
    # bound: an_older_run_altered_or_continued_from_elsewhere_is_still_refused
