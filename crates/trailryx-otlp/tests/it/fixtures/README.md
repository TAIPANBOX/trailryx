# AgentCore fixtures

OTLP/JSON lines, one export per line, in the shapes a Strands Agents 1.69.0
agent on Amazon Bedrock AgentCore Runtime exports through ADOT. Built by hand
from the run of 2026-12-10 and the Strands trace documentation read the same
day; the session ids, span ids and cycle ids are rewritten and no prompt or
completion is kept.

- `agentcore-strands-cycles.jsonl`: one export holding four invocations, four
  sessions, one shared trace id. Each invocation is `invoke_agent`, two
  `execute_event_loop_cycle` spans, the first holding a `chat` and an
  `execute_tool`, the second the final `chat`. Every span carries `session.id`.
- `agentcore-strands-partly-sessioned.jsonl`: the model calls come from the
  botocore instrumentation, which does not read the runtime's baggage, so they
  carry no `session.id` and no agent attribute. Line 1 is one invocation in one
  export. Lines 2 and 3 are a second invocation exported in two parts, its
  model calls first because they end first.
