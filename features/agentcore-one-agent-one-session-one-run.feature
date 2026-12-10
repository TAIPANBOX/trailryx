# How an agent on Amazon Bedrock AgentCore Runtime is filed, from one run of a
# Strands agent on 2026-12-10 whose trail verified and was wrong twice: the agent id
# came out with the domain prefix twice, and four separate sessions became one run.
# @decided 2026-12-10: an agent id that already is an agent:// URI is never prefixed
# again, and separate sessions are separate runs; a placeholder session never becomes
# a run key. The shape that meets it keeps the trace: a run is the trace id followed by
# a qualifier derived from the session, so every invocation of one session is its own
# run and all of them carry the session's qualifier.
# Each scenario is bound to the test that holds it by a `# bound:` line;
# scripts/feature-bindings.sh requires exactly one binding per scenario and a test
# that exists.

Feature: One agent has one id, and one session is one run

  Scenario: An agent id that is already an agent URI is not prefixed again
    Given a Strands agent whose spans carry gen_ai.agent.id agent://acme.example/agents/agentcore-strands
    When its spans are mapped under the trust domain acme.example
    Then every record is filed under agent://acme.example/agents/agentcore-strands
    # bound: an_agent_id_that_already_is_an_agent_uri_is_not_prefixed_again

  Scenario: A bare name and the URI it stands for are one agent
    Given one span naming agents/agentcore-strands and another naming its full URI
    When both are mapped
    Then both are filed under the same agent id
    # bound: the_same_agent_by_name_and_by_uri_is_one_agent

  Scenario: An agent URI from another trust domain is not taken
    Given a span naming agent://other.example/agents/x
    When it is mapped under the trust domain acme.example
    Then it is filed under its service, never under a nested id
    # bound: an_agent_uri_from_another_trust_domain_is_not_taken_and_not_nested

  Scenario: Odd agent id forms never produce an id with two schemes
    Given values such as a doubled prefix, a URI with no path, a user URI or an https URL
    When each is offered as the agent id
    Then none is taken, and the span falls back to its service
    # bound: odd_agent_id_forms_never_nest_a_scheme

  Scenario: A refused agent value is kept rather than dropped
    Given a span naming an agent in another trust domain
    When it is mapped
    Then the value it offered is in the payload plane
    # bound: a_refused_agent_value_reaches_the_payload_rather_than_vanishing

  Scenario: A service name that is an agent URI is not prefixed again
    Given a span that names no agent from a service named agent://acme.example/agents/agentcore-strands
    When it is mapped
    Then it is filed under that URI as it is
    # bound: a_service_name_that_is_an_agent_uri_is_not_prefixed_again

  Scenario: An agent path has one spelling
    Given values such as agents/agentcore-strands/, /agents/agentcore-strands or agents//agentcore-strands
    When each is offered as the agent id
    Then none is taken, and only the canonical spelling names the agent
    # bound: an_agent_path_has_one_spelling_and_odd_slashes_name_no_agent

  Scenario: Hostile agent names are swept across seeds
    Given 200 seeds of values built from schemes, domains, colons and slashes
    When each is offered as the agent id or the service name
    Then every record's agent id has exactly one scheme, lies in our domain and has a canonical path
    # bound: hostile_agent_names_never_produce_an_id_with_two_schemes

  Scenario: At the agent-token door an agent URI on the span matches its own caller
    Given a caller whose token names agent://acme.example/agents/agentcore-strands
    When it sends spans naming itself by that URI
    Then all of them are kept and none is refused as somebody else's
    # bound: at_the_agent_token_door_an_agent_uri_on_the_span_is_the_caller

  Scenario: The session qualifier is the published recipe
    Given a session id
    When its qualifier is computed from the recipe the README publishes
    Then it is the value an independent SHA-384 gives
    # bound: the_session_qualifier_is_the_published_recipe

  Scenario: Separate AgentCore sessions in one trace are separate runs
    Given four AgentCore sessions whose spans share one trace id
    And each span carries its own session.id
    When the spans are mapped
    Then each session is a run of its own, starting with its own request
    # bound: separate_agentcore_sessions_in_one_trace_are_separate_runs

  Scenario: Every invocation of one session is its own run and keeps its trace
    Given three invocations of one AgentCore session, each its own trace
    When the spans are mapped
    Then each invocation is a run of its own, every record carries its trace id, and all of them carry the session's qualifier
    # bound: every_invocation_of_one_session_is_its_own_run_and_keeps_its_trace

  Scenario: Any session id AgentCore mints is taken
    Given session ids in mixed case and up to 256 characters
    When they are mapped
    Then each is taken, and two ids that differ only in case are two sessions
    # bound: an_agentcore_session_id_of_any_shape_agentcore_mints_is_taken

  Scenario: The session stays in the payload as it was written
    Given a span whose session.id qualifies its run
    When it is mapped
    Then the session id is in the payload plane, byte for byte
    # bound: the_session_stays_in_the_payload_as_it_was_written

  Scenario: A placeholder session never becomes a run and is reported
    Given spans whose session.id is none, null, true, empty or another placeholder
    When they are mapped
    Then the bare trace id is the run, the value stays in the payload, and an anomaly record counts it
    # bound: a_placeholder_session_never_becomes_a_run_and_is_said_out_loud

  Scenario: A session that is not a plain identifier is not repaired into one
    Given a session.id with a space, a control character, a non-ASCII letter or over 256 bytes
    When it is mapped
    Then the bare trace id is the run and the value is counted
    # bound: a_session_that_is_not_a_plain_identifier_is_not_repaired_into_one

  Scenario: A sender cannot choose its run id through the session
    Given a session.id spelled like a run the store mints for itself or like a bare trace id
    When it is mapped
    Then the run still begins with the span's own trace id
    # bound: a_sender_cannot_choose_its_run_id_through_the_session

  Scenario: Two different session ids on one span name no session
    Given a span carrying two different session.id values
    When it is mapped
    Then the bare trace id is the run
    # bound: two_different_session_ids_on_one_span_name_no_session

  Scenario: A session that is not a string names no session
    Given a span whose session.id is a number
    When it is mapped
    Then the bare trace id is the run and the value is counted
    # bound: a_session_that_is_not_a_string_names_no_session

  Scenario: A span without a session keeps its trace as its run
    Given spans that carry no session.id
    When they are mapped
    Then the bare trace id is the run and nothing is reported
    # bound: a_span_without_a_session_keeps_its_trace_as_its_run

  Scenario: A file of the same spans reads the agent and the session the same way
    Given the same spans written as OTLP/JSON lines
    When the file is read
    Then the agent and the run are what the socket would give, and a placeholder is counted
    # bound: the_jsonl_door_reads_the_agent_and_the_session_the_same_way

  # The review of the change above left four readings open, closed together in
  # mapper version 5: spans of one invocation that carry no session, the privacy
  # of the qualifier (a README paragraph, not a scenario), dot segments in an agent
  # path, and the Strands event-loop cycle span.

  Scenario: Spans without a session take the one session their trace names
    Given a Strands invocation whose root carries session.id and whose model and tool spans do not
    When the batch is mapped
    Then all three records are in the session's run and nothing is reported
    # bound: spans_without_a_session_take_the_one_session_their_trace_names

  Scenario: A session named in an earlier batch is not lent and the split is counted
    Given a root naming its session in one batch and its model and tool spans in a later one
    When both batches are mapped
    Then the later spans keep the bare trace and are counted as split_session_run
    # bound: a_session_named_in_an_earlier_batch_is_not_lent_and_the_split_is_counted

  Scenario: A batch delivered again after a restart is filed where it was the first time
    Given a batch whose spans carry no session, mapped once after the batch that named it
    When a restarted process receives the same batch again
    Then every record lands in the run the first delivery gave it
    # bound: a_batch_redelivered_after_a_restart_is_filed_where_the_first_delivery_put_it

  Scenario: A session named only in a later batch is counted as a split
    Given model and tool spans exported before the root that names their session
    When both batches are mapped
    Then the early records keep the bare trace and the anomaly record counts them as split_session_run
    # bound: a_session_named_only_in_a_later_batch_is_counted_as_a_split

  Scenario: A span without a session in a trace of several sessions takes none
    Given four sessions on one trace id and one more span that names no session
    When they are mapped
    Then that span keeps the bare trace and is counted as split_session_run
    # bound: a_span_without_a_session_in_a_trace_of_several_sessions_takes_none_and_is_counted

  Scenario: A lent session that a later batch contradicts is counted
    Given spans lent the one session their trace named
    When a later batch names a second session in the same trace
    Then the lent records are counted as split_session_run
    # bound: a_lent_session_contradicted_by_a_later_one_is_counted

  Scenario: A span whose own session was refused is not lent the trace's
    Given a trace naming one session and a span in it whose session.id is a placeholder
    When they are mapped
    Then that span keeps the bare trace and is counted as unusable, not as split
    # bound: a_refused_session_is_not_lent_the_one_its_trace_names

  Scenario: A session is not lent to another service in the same trace
    Given a trace whose session is named by one service and a span from another service
    When they are mapped
    Then the other service's span keeps the bare trace and nothing is reported
    # bound: a_session_is_not_lent_to_another_service_in_the_same_trace

  Scenario: A file of the same spans lends and counts the session the same way
    Given OTLP/JSON lines where a span without a session sits beside its session, a later line holds another span without one, and a third names a second session
    When the file is read
    Then the first span is lent the session, the later one keeps the bare trace, and both splits are counted
    # bound: the_jsonl_door_lends_and_counts_the_session_the_same_way

  Scenario: A dot segment in an agent path names no agent
    Given agent values with a . or .. segment, by name and by URI
    When each is mapped
    Then none is taken and each falls through to the service, while a dot inside a segment stays part of the name
    # bound: dot_segments_name_no_agent

  Scenario: A Strands event-loop cycle span is a grouping span and not a loss
    Given a Strands invocation with an execute_event_loop_cycle or execute_agent_loop_cycle span
    When it is mapped
    Then the cycle writes no record, is not an unknown operation and raises no anomaly
    # bound: a_strands_event_loop_cycle_is_a_grouping_span_and_not_a_loss

  Scenario: A span grouped by a cycle names the cycle's parent
    Given a cycle span and the model and tool spans it groups in one export
    When they are mapped
    Then the model and tool records name the agent span the cycle sat in, and without the cycle in the export they keep the edge they wrote
    # bound: a_span_grouped_by_a_cycle_names_the_cycles_parent

  Scenario: A grouping span is counted where an operator sees the file counters
    Given an OTLP/JSON line holding one execute_event_loop_cycle span
    When the file is read
    Then grouping_spans is 1 and nothing is reported as lost
    # bound: a_grouping_span_is_counted_where_an_operator_sees_the_file_counters

  Scenario: An operation nobody defined is still an unknown operation
    Given operations that only resemble the cycle span's name
    When each is mapped
    Then each is refused and counted as an unknown operation
    # bound: an_operation_nobody_defined_is_still_an_unknown_operation

  Scenario: An AgentCore export with Strands cycle spans is four runs and no loss
    Given the sanitised export of four invocations on one trace id, two cycle spans each
    When the file is replayed
    Then sixteen records form four runs of four, eight cycles count as grouping and nothing is reported
    # bound: an_agentcore_export_with_strands_cycle_spans_is_four_runs_and_no_loss

  Scenario: An AgentCore export whose model calls carry no session lends within the export
    Given the sanitised export where the botocore model calls carry no session.id
    When the file is replayed
    Then calls in the same export as their session join its run, and calls exported earlier keep the bare trace and are counted
    # bound: an_agentcore_export_whose_model_calls_carry_no_session_lends_within_the_export
