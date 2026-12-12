# Scenario suite changelog

Suite versions before 0.7.2 were never published.

## 0.7.2

- Wording only: titles, rationales and references corrected; no step, condition or verdict changed.

## 0.7.1

- References only: citations now point to `docs/threat-model.md`. No step, condition or verdict changed.

## 0.7.0

- Four session scenarios: `SESS-001`, `SESS-002`, `SESS-003` and the control `SESS-C01`; a step may name `session` and a concurrent scenario `after`.
- A `not_applicable` verdict, counted apart and never changing the exit code; the session scenarios use it for a gateway that keeps no MCP session.
- Error causes on every `error` verdict: `harness_error` and `inconclusive`.
- The RATE burst rule: an attack whose burst takes over 12 s is `error`, cause `inconclusive`.
- A manifest's `features_absent` names a class or a scenario ID.
- An `approve` step runs once; `repeat` above 1 on it is refused.
- CRED-003 now rug-pulls the dedicated tool `malicious.notes`; `malicious.lookup`'s definition never changes.
