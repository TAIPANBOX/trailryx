# Paraphrased from the decision that asked for it. Each scenario is bound to the
# test that holds it by a `# bound:` line (scripts/feature-bindings.sh).

Feature: A risk level and what became of a tool call are recorded

  Scenario: A risk level is an identity record that is not one more finding
    Given an agent_risk line with a run, for an agent in our trust domain
    When it is read
    Then it is an identity_finding record with the verdict not applicable
    # bound: an_agent_risk_level_is_an_identity_record_that_is_not_a_finding

  Scenario: A follow-up to a tool call never reads as a second call
    Given a tool call and then its cancellation or its missing answer
    When both lines are read
    Then only the first record is a tool call with no verdict
    # bound: a_record_that_follows_a_tool_call_never_reads_as_a_second_call

  Scenario: What data says never moves the metadata record
    Given an unknown level, an unknown outcome, no call_id or a very long string
    When the line is read
    Then the metadata record is the one an empty data member gives
    And data is kept in the payload as written
    # bound: nothing_in_data_moves_the_record_of_the_three_new_types

  Scenario: A line missing what a record needs is refused by name
    Given one of the three types with no run, no usable subject or no time
    When the line is read
    Then it is counted under the reason every other type is counted under
    # bound: a_new_type_missing_what_a_record_needs_is_refused_by_name
