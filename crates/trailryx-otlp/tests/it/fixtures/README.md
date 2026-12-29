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

# TokenFuse fixtures

The body of one `POST /v1/traces` each, byte for byte as the TokenFuse gateway
sent it, with no newline at the end.

- `tokenfuse-transition.json`: `TOKENFUSE_OTLP_SEMCONV` unset, which is
  `transition`. SHA-256
  `726d6d0752b848c6234f4af8460b86eac06128b8beae54c3e8570e321ff9f96d`.
- `tokenfuse-latest.json`: `TOKENFUSE_OTLP_SEMCONV=latest`. SHA-256
  `e86c9fa4cd1cadefe99035472afd22246efecb51f71cef12bbd0a44a5fab0b6b`.

Source: TAIPANBOX/tokenfuse at commit `993e809` of `main`. Captured on
2026-12-29 on GitHub Actions (run 52632631377) from the binary's own test
`crates/gateway/tests/it/otlp_span_names.rs`, with one added step that wrote the
collector's body to a file. That test starts the gateway with its stub upstream
and makes one call as the synthetic agent `agent://acme.example/support/triage`,
so there is no real traffic, prompt or credential in either file.

Do not edit them by hand. To refresh them, capture again from a newer commit and
change the commit and the hashes here.
