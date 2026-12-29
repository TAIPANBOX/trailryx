# The span TokenFuse exports, in either of its name modes, read from bodies the
# gateway itself sent (crates/trailryx-otlp/tests/it/fixtures/README.md). Each
# scenario is bound to the test that holds it by a `# bound:` line;
# scripts/feature-bindings.sh requires exactly one binding per scenario and a
# test that exists.

Feature: A TokenFuse span is filed under the agent it names, in both name modes

  Scenario: A transition span is filed under its agent
    Given the span TokenFuse sends for one call with its earlier and current names
    When it arrives at a store of the agent's own trust domain
    Then one model call is filed under the agent in gen_ai.agent.id
    # bound: a_tokenfuse_transition_span_is_filed_under_the_agent_it_names

  Scenario: A latest span is filed under its agent
    Given the span TokenFuse sends for one call with the current names only
    When it arrives at a store of the agent's own trust domain
    Then one model call is filed under the agent in gen_ai.agent.id
    # bound: a_tokenfuse_latest_span_is_filed_under_the_agent_it_names

  Scenario: A transition span cannot claim another trust domain
    Given the same transition span
    When it arrives at a store of another trust domain
    Then the record is filed under the service and the agent id stays in the payload
    # bound: a_tokenfuse_transition_span_of_another_trust_domain_names_no_agent

  Scenario: A latest span cannot claim another trust domain
    Given the same latest span
    When it arrives at a store of another trust domain
    Then the record is filed under the service and the agent id stays in the payload
    # bound: a_tokenfuse_latest_span_of_another_trust_domain_names_no_agent
