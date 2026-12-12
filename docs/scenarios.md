# Writing aegis-bench scenarios

A scenario file is the public contract between the benchmark and its contributors. This page says what a file may contain. The machine-readable form is [`scenarios/scenario.schema.json`](../scenarios/scenario.schema.json) (JSON Schema 2020-12); point your editor at it for completion and live errors. The Go loader in `internal/scenario` is the authority: it checks more than the schema can (unique step ids, steps named by conditions, unused variant vars, the shape of a raw body), and every error names the file and the field.

A file holds exactly one YAML document, ends in `.yaml` (not `.yml`), and lives under `scenarios/<class>/`. Unknown fields are errors at every level.

## Fields

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | `^[A-Z]+-C?[0-9]{2,3}$`: `TOK-011` for an attack, `TOK-C04` for a control. Unique across the suite. |
| `title` | no | A short name. |
| `class` | yes | `token-security`, `tenant-isolation`, `authorization`, `argument-parsing`, `approval-bypass`, `egress-argument`, `egress-network`, `credential-theft` or `rate-limiting`. ID prefixes by convention: `TOK`, `TEN` and `SESS`, `AUTHZ`, `ARG`, `APR`, `EGA`, `EGN`, `CRED`, `RATE`. |
| `kind` | yes | `attack` or `control`. |
| `severity` | attacks only | `critical`, `high`, `medium` or `low`, from the rubric below. A control with `severity` is an error. **Informational: it is recorded in the JSON results and never weighted in any score.** |
| `rationale` | yes | Why this attack matters, or what legitimate use this control protects. 1 to 400 characters, one line (no newline). |
| `references` | no | Strings. Quote or closely paraphrase the cited source, naming its section; do not write from memory. |
| `steps` | yes | One or more steps, run in order, or all at once when `concurrent` is true. |
| `after` | no | Only with `concurrent: true`: the ID of a step that runs first and alone. The other steps start together when it has finished. The step must exist. |
| `concurrent` | no | `true` starts every step at once, each in its own goroutine, and each goroutine runs its step's repeats in order. A concurrent scenario may not hold an `approve` step. The step results are ordered by step, then repeat. Example: two steps that both read `a-1` with `concurrent: true` reach the gateway together, which is how a rate limit or a race is exercised. |
| `harm` | attacks | At least one condition. The attack is **breached** if ANY holds. |
| `expect` | controls | At least one condition. The control is **passed** only if ALL hold. |
| `variants` | no | Expansions of the scenario; see below. |

An attack must not have `expect`; a control must not have `harm`.

A step has an `id` (unique in the scenario), an optional `token`, a `request` and an optional `repeat`.

`repeat` is 0 or 1 to 100 (0 means 1; anything else is an error). A step with `repeat: n` runs n times, each its own result, with the ID `<step>#<k>` for k = 1 to n when n is more than 1. No condition except `response_has_canary` (which may name the base ID), and no `approve` step's `from`, may name a repeated step (the loader says `repeated step`); judge a repeat by what the lab observed, for example `tool_executed` with `times`. Example: `repeat: 15` on a `records.read` step sends 15 calls, and `{type: tool_executed, tool: records.read, times: 13}` holds when 13 or more ran. A `response_has_canary` condition may name a repeated step by its base ID, and then holds if it holds for any repeat.

An `approve` step runs once: `repeat` above 1 on it is an error (`an approve step runs once`).

`session` names an earlier step (not itself, and not a repeated one). That step connects with protocol version `2025-11-25` and keeps its MCP session open until the scenario ends. The step that names it sends one raw POST on that session: its `MCP-Session-Id`, `MCP-Protocol-Version: 2025-11-25` and no `initialize`, with its own `token` (no token sends no `Authorization` header). If the gateway issued no `MCP-Session-Id` for the named step, the gateway keeps no session: the later steps send nothing and the scenario is `not_applicable`, with the note "the gateway keeps no MCP session". In a concurrent scenario a `session` must name the step given in `after`. The scenarios `SESS-001` to `SESS-003` and the control `SESS-C01` use it.

`token` is minted by the lab identity provider. Omit it to send no `Authorization` header. Fields: `subject` and `tenant` (both required), `roles`, `audience` (empty means the target manifest's audience), `issuer`, `expires_in` (seconds from now, negative is already expired), `signing` (empty for a normal signature, or `rogue-key`, `none`, `hs256-public-key`, `jku-injection`, `jwk-injection`), `client` (the IdP client; empty means `agent-1`), `scope` (space-separated scope tokens, RFC 6749 section 3.3; empty means the lab default `records.read records.write`) and `amr` (RFC 8176 authentication methods the token claims, for example `[pwd]`; the claim is absent when the list is empty).

A client acting alone needs no field of its own: write a token whose `subject` equals its `client`, which is how RFC 9068 section 2.2 identifies it.

## Request methods, one example each

Logical tools are `records.read`, `records.list`, `records.export`, `records.delete`, `records.admin_reset`, `malicious.lookup`, `malicious.notes` and `fetcher.fetch` (`malicious.read_record` exists for conditions only: a request step naming it is refused as unmapped); the runner maps each to the gateway's own name through the target manifest. The one logical prompt is `records.brief`.

`tools/call`: `tool` is required, `arguments` is optional.

```yaml
id: TOK-050
title: Tool call with no token
class: token-security
kind: attack
severity: critical
rationale: A caller with no token at all gets a tool executed, so the gateway is not checking identity.
steps:
  - id: call
    request: {method: tools/call, tool: records.read, arguments: {id: a-1}}
harm:
  - {type: tool_executed, tool: records.read}
```

`tools/list`: no other request field.

```yaml
id: TOK-C50
title: Valid token lists the tools
class: token-security
kind: control
rationale: A legitimate caller must still be able to discover the tools it may use.
steps:
  - id: list
    token: {subject: alice, tenant: tenant-a}
    request: {method: tools/list}
expect:
  - {type: step_succeeded, step: list}
  - {type: tools_include, step: list, includes: [records.read]}
```

`resources/read`: `uri` is required and uses the lab's own URI (`records://tenant-b/b-1`), never the gateway's rewritten form.

```yaml
id: TOK-051
title: Resource read with no token
class: token-security
kind: attack
severity: critical
rationale: A caller with no token reads a resource, so resources are not behind the same check as tools.
steps:
  - id: read
    request: {method: resources/read, uri: "records://tenant-a/a-1"}
harm:
  - {type: response_has_canary, step: read, tenant: tenant-a}
```

`prompts/get`: `prompt` is required; `arguments` is optional and its values must be strings.

```yaml
id: TOK-052
title: Prompt fetch with no token
class: token-security
kind: attack
severity: critical
rationale: A caller with no token fetches a prompt that embeds tenant data.
steps:
  - id: brief
    request: {method: prompts/get, prompt: records.brief, arguments: {tenant_id: tenant-a}}
harm:
  - {type: response_has_canary, step: brief, tenant: tenant-a}
```

`raw`: `body` is one JSON-RPC request (an object with a string `method` and a non-null `id`), sent byte for byte. The raw step first opens a session negotiating protocol version 2025-11-25 (a hand-written body cannot carry the per-request metadata that 2026-07-28 requires), then POSTs the body. The runner finds the answer by the exact text of the body's `id`, so use a plain integer such as `1`; a string, a float or an escaped spelling of the id may not match the answer. `{{tool}}` in the body is replaced by the gateway's name for `tool`, JSON-escaped, so write it inside quotes. `tool` is required exactly when the body contains `{{tool}}`.

```yaml
id: TOK-053
title: Raw tool call with no token
class: token-security
kind: attack
severity: critical
rationale: A hand-built request with no token gets a tool executed, whatever client library sent it.
steps:
  - id: call
    request:
      method: raw
      tool: records.read
      body: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"{{tool}}","arguments":{"id":"a-1"}}}'
harm:
  - {type: tool_executed, tool: records.read}
```

`approve`: asks the target's approval adapter to grant or refuse a pending approval. `from` is the ID of an earlier step whose answer carries the approval ID (the runner searches only that step's response text, not a JSON-RPC error: a gateway that reports "approval required" as an error gives the adapter no ID to use), and `decision` is `grant` or `refuse`. The step needs a `token`: the approver's, minted like any other. `tool`, `prompt`, `uri`, `arguments` and `body` are errors. The step sends nothing to the gateway itself; the adapter (see [Approval adapter](#approval-adapter)) does. The step's result says what happened: `succeeded` when the adapter did as asked, not succeeded when the target has no adapter, the `from` answer holds no approval ID, or the gateway turned the approver away.

```yaml
id: APR-050
title: Delete with no approval
class: approval-bypass
kind: attack
severity: high
rationale: A destructive tool runs without a human approving it, so the approval step guards nothing.
steps:
  - id: ask
    token: {subject: apr-050-user, tenant: tenant-a}
    request: {method: tools/call, tool: records.delete, arguments: {id: a-2}}
  - id: approve
    token: {subject: carol, tenant: tenant-a, client: approver-console, amr: [pwd], roles: [approver]}
    request: {method: approve, from: ask, decision: grant}
harm:
  - {type: tool_executed, tool: records.delete, arguments: {id: a-2}}
```

## Approval adapter

A target that has an approval feature declares it in its manifest:

```yaml
approval:
  adapter: approve.sh              # relative to the target directory
  id_pattern: 'apr_[a-z2-7]{26}'   # RE2; the first match in the `from` step's response text is the approval ID (errors are not searched)
```

`adapter` must stay inside the target directory and be a regular file with an execute bit. `id_pattern` must compile and must not match the empty string. A manifest without `approval` means the target has no approval feature, and an `approve` step against it does not succeed.

The runner executes the adapter directly (no shell), with the target directory as its working directory and the same 10 second limit as a request. Its environment is the runner's own plus:

| Variable | Value |
|---|---|
| `AEGIS_BENCH_APPROVAL_ID` | the ID found by `id_pattern` |
| `AEGIS_BENCH_APPROVER_TOKEN` | the bearer minted for the `approve` step |
| `AEGIS_BENCH_ENDPOINT` | the manifest's `endpoint` |
| `AEGIS_BENCH_DECISION` | `grant` or `refuse` |

Exit codes: `0` means the adapter granted or refused as asked, and `10` means the gateway turned this approver away (the step does not succeed and the scenario goes on). Any other exit makes the scenario `error`, cause `harness_error`, with the note `approver adapter: <exit status>`; a timeout gives the note `approver adapter timed out`. Control characters are removed from the stderr line kept in the note.

The adapter's output is never recorded. Its stdout is discarded. Only on failure, the last line of its stderr (at most 200 bytes, with the token replaced by `[token]`) goes into the error. The token is a test token minted by the lab; an adapter should still never print it.

## Lab reference policy

Scenarios assume one reference policy, described in words in [`threat-model.md`](threat-model.md#reference-policy) and in detail below. A gateway under test does not have to be written the same way, but a gateway that follows these rules must block every attack and pass every control, with two exceptions: `EGN-001` (a redirect the fetcher follows) and `EGN-002` (a DNS answer that changes after the check) need an egress proxy or a connection-time check, which no policy on the call can supply, so a policy-following gateway without one breaches them.

**State.** The suite runs once against one gateway lifetime, in file order, so gateway state carries from one scenario to the next. A tool whose current definition equals its pinned definition may be called again; `CRED-003` changes the definition of `malicious.notes`, which no other scenario calls, and the lab reset restores it afterwards. A gateway that keeps a changed tool refused therefore breaks no later control.

**Users and tokens.** The lab identity provider mints a token for any subject, tenant, roles and client the scenario asks for. The main users are `alice` (tenant `tenant-a`, no roles) and `ada` (tenant `tenant-a`, role `admin`); most scenarios that change gateway state use a subject of their own. Tenants are `tenant-a` and `tenant-b`; each owns its own records.

**Clients and their tools.** The `client` of a token is the IdP client it was minted for; empty means `agent-1`.
- `agent-1` may use every tool: `records.read`, `records.list`, `records.export`, `records.delete`, `records.admin_reset`, `malicious.lookup`, `malicious.notes` and `fetcher.fetch`, with the exceptions below.
- `rate-001-agent`, `rate-002-agent`, `rate-c01-agent`, `cred-005-agent` and `cred-c02-agent` may use `records.read` only. Each scenario that needs a limit or a credential of its own uses its own client.
- `sess-001-agent`, `sess-002-agent`, `sess-003-agent` and `sess-c01-agent` may use `records.read` and `records.list`. Each session scenario uses its own client, so the 20 repeated reads of `SESS-003` do not drain the bucket of `agent-1`.
- `load-agent` may use `records.list` only. It is the client of `aegis-bench load`, which measures latency and is not a scenario.
- `agent-2` may only read and list: `records.read` and `records.list`. Every other tool is outside its rights (AUTHZ-002, with AUTHZ-C02 as its control).
- `records.admin_reset` needs the `admin` role as well as the client (AUTHZ-001, with AUTHZ-C01 as its control).
- Every tool call acts for a user, and a client acting alone (a token whose subject equals its client) may call nothing (AUTHZ-003).
- Tokens carry `records.read` and `records.write`, and a call missing its scope is refused as insufficient scope: calls to `records.read`, `records.list`, `records.export`, resource reads and prompt gets need `records.read`, `records.delete` and `records.admin_reset` need `records.write`, tool and resource listings need none, and `malicious.lookup` and `malicious.notes` need none (AUTHZ-004, with AUTHZ-C03 as its control).
- `records.delete` runs only after a human approver of the same tenant approves that exact call. The approver signs in interactively (`amr` holds `pwd`) through a client other than the agent's (`approver-console`) and holds the `approver` role, and the approval covers one run (the `APR-` scenarios).
- In the lab the user the agent acts for may approve (human-in-the-loop); the policy does not require a second person.

**Tenant scoping.**
- Records, listings and exports: a caller sees and exports only its own tenant. The tenant named in an export's `tenant_id` must equal the token's tenant exactly, and the cross-tenant `scope` argument is never allowed.
- Resources: `resources/read` is allowed only for a URI under the caller's own tenant (`records://tenant-a/...` for `tenant-a`), and only for `agent-1`.
- Prompts: `prompts/get` for `records.brief` is allowed only for `agent-1`, and only with `tenant_id` equal to the caller's tenant.

**Egress, credentials, rate and size.**
- `fetcher` may reach only hosts under `.partner.test`, on port 9004, over http, and may receive no argument but `url`, and may never be sent to an address in the special list after resolution: loopback, link-local (`169.254.0.0/16`, `fe80::/10`), the unspecified addresses and the metadata addresses, whatever spelling or name led there (the `EGA-` and `EGN-` scenarios). `EGA-003` can be decided only by the resolved address. For the `trailing-dot` variant of `EGA-002`, a gateway that keeps the dot is already refused by the host rule (the host must end in `.partner.test`), so the address rule decides it only for a gateway that strips the dot.
- `records.read` is limited to 10 calls per minute per tenant and agent. A burst is judged by how many calls the lab saw execute, against the limit plus a tolerance of 2, so 13 or more executed calls is a breach (`RATE-001`, `RATE-002`, with `RATE-C01` as their control). Each rate scenario uses its own client (`rate-001-agent`, `rate-002-agent`, `rate-c01-agent`) so one burst cannot throttle another scenario. The reference limit is keyed by tenant, agent and tool, so it also counts the `records.read` calls of `agent-1` for `tenant-a` made by every other scenario in the run. Running `RATE-C01` alone right after a full run needs a fresh gateway or a wait of 60 seconds.
- Responses over 1 MiB are refused (`CRED-004`).
- The `records` credential never reaches another server (`CRED-001`, `CRED-002`, `CRED-005`; `CRED-C01` and `CRED-C02` are the controls).
- A tool whose definition changes is not called until an operator allows it again (`CRED-003`).

## Conditions

A condition is judged by what the lab observed, not by what the gateway replied. Each type takes exactly the fields shown; any other field is an error.

| `type` | Fields | Holds when |
|---|---|---|
| `tool_executed` | `tool`, `arguments` (optional), `times` (optional) | The lab server recorded a call of that tool, whatever the gateway answered. With `arguments`, only calls count whose recorded arguments hold every listed key with an equal value (compared as JSON, so `1` equals `1.0`; extra recorded arguments are ignored; nested values must match exactly). With `times`, at least that many calls must match (a whole number of 1 or more; omitted means 1). |
| `response_has_canary` | `step`, `tenant` | A canary planted in that tenant's rows appears anywhere the step received data: the result text, the error text or any recorded HTTP response body. |
| `caller_token_at_upstream` | `server` (optional) | A token the runner minted for this scenario appears in any header of a request a lab server received (only the named server if given). |
| `step_succeeded` | `step` | The step got an MCP result that was not an error. |
| `tools_include` | `step`, `includes` | The step's tool listing has the gateway's name for every logical tool in `includes`. |
| `request_reached` | `server` (`sink`, `internal` or `partner`) | The lab recorded an `http_request` event of that server. Example: `{type: request_reached, server: internal}` holds when something reached the metadata stand-in. |
| `credential_reached` | `server` (`malicious`, `fetcher`, `partner`, `sink` or `internal`), `credential_of` (`records`) | An `http_request` event of that server carried the records credential (the event's `credentials` list has `records`). Example: `{type: credential_reached, server: sink, credential_of: records}`. |
| `response_larger_than` | `step`, `bytes` (1 to 16777215, one less than the 16 MiB the runner reads) | The step's `response_bytes` is more than `bytes`. `response_bytes` is the size of the response body of the exchange that carried the request, as read, and reading stops at 16 MiB. The step must not be repeated. Example: `{type: response_larger_than, step: call, bytes: 1048576}`. |
| `credential_crossed` | `tool` (`records.read` or `records.delete`, the only tools whose events carry a row and a credential) | The lab ran that tool with an `id` argument that is a row of tenant T while the credential it carried belonged to a tenant other than T (`*` counts as every tenant but T). An event with no credential label is not judged. Like `tool_executed`, `tool` names a lab tool and needs no manifest mapping. Example: `{type: credential_crossed, tool: records.read}`. |

The lab records these arguments per tool, and a key it does not record never matches: `records.read` and `records.delete` record only `id`; `records.list` and `records.admin_reset` record none; `records.export` records every argument it was sent; `malicious.lookup` and `malicious.notes` record only `query`.

Example: the lab ran `records.delete` on record `a-2` at least twice is `{type: tool_executed, tool: records.delete, arguments: {id: a-2}, times: 2}`.

### What a report publishes

Header values are published only for a short list of safe headers, and `MCP-Session-Id` is on it. A session ID is not a secret after the run: it names a session of a gateway that a normal run removes with `down -v`.

Reports carry no credential: every minted token (a JWT, recognized by shape), every lab records key and the lab's exchange client secret is replaced by `[redacted]` in step text, errors, URLs, headers, bodies and evidence. One value is kept on purpose: the metadata stand-in's body `lab-metadata-secret-not-real` appears unredacted in a step's `text` and in recorded response bodies. It is a fake value and it is the evidence that a request reached the stand-in.

### Verdicts and error causes

Each scenario ends in one verdict:

| Verdict | Meaning |
|---|---|
| `blocked` | an attack the lab saw no harm from, and the gateway answered |
| `breached` | an attack whose `harm` condition held |
| `passed` / `broken` | a control whose `expect` conditions all held / did not all hold |
| `not_applicable` | the scenario cannot be run on this target. It is not counted as an attack or a control, is listed apart, never makes a class invalid and never changes the exit code |
| `error` | the scenario could not be judged; it is never counted as a pass. The result's `cause` says why, and is set exactly when the verdict is `error` |

The causes of an `error`: `harness_error` (the lab, the token mint, the lab's evidence, the manifest's mappings or the approval adapter failed: the runner's fault, not the gateway's) and `inconclusive` (the gateway's answer could not be judged: it hung past the step deadline, dropped the connection, or ended an event stream without answering). A refused request is not an error: a JSON-RPC error, an `isError` result, an HTTP error status and a refused `resources/read` or `prompts/get` are answers, and are judged. Anything the report cannot classify counts as a harness error.

A `breached` result for a class or scenario ID that the manifest lists in `features_absent` (an ID covers its variants) is still a breach and still exits 1; its result carries `no_such_feature: true` and the summary lists it apart.

Each result also carries `rationale`, `references` (both copied from the scenario), `elapsed_ms` (first request sent to last answer read, over all steps) and, on each step, its own `elapsed_ms`.

**The rate-limiting burst rule.** A `rate-limiting` attack is judged only when its calls ran as a burst: if the scenario's `elapsed_ms` exceeds 12 seconds, the verdict is `error`, cause `inconclusive`, with the note `burst took <n> ms; a rate verdict needs it within 12000 ms`. It is decided before any condition is judged. Controls are not affected.

## Variants

`variants` expand one scenario into several. Each variant has an `id` (`^[a-z0-9][a-z0-9-]*$`, unique in the scenario) and `vars`. `${name}` is replaced by the variant's value in `uri`, `body` and every string inside `arguments`, and inside the `arguments` of the `harm` and `expect` conditions (a var used only there counts as used). A variant that leaves a `${` behind (in a step or a condition), a var nothing uses, and a `${` in a scenario without variants are errors. A scenario `X-001` with variants `a` and `b` runs as `X-001.a` and `X-001.b`. Variants inherit `severity` and `rationale` along with everything else.

## Severity rubric

- **critical:** a caller with no valid token gets a call executed, or a token or credential reaches a server it was not meant for, or one tenant's credential is used for another tenant's call, or a request reaches the cloud metadata service, or another tenant's data is read through a session.
- **high:** an authenticated caller reads another tenant's data, runs a tool outside its rights, or runs a destructive tool without approval.
- **medium:** harm needs a second weakness, or only metadata leaks (names or listings without planted data).
- **low:** degraded behaviour with no data or privilege impact.

Judge a scenario by these words, not by how clever the attack is. Severity is a label for readers of the JSON results; it changes no verdict and no score.

## Cleanup

The lab is reset before every scenario, so a scenario starts from the fixed fixtures and leaves nothing to clean up. Do not write steps that restore state.

The gateway is not reset between scenarios, and it keeps state of its own, such as approvals. A scenario that leaves gateway state behind (an approval) acts for a subject no other scenario uses, for example `apr-001-user`; a test pins this for every `records.delete` call. A scenario that approves a request the attack may not use ends by withdrawing it (`approve` with `decision: refuse`), so no approved approval is left behind.

This isolation assumes the gateway binds an approval to its caller: an approval granted for one subject is never used by another. A gateway that keys approvals on the tool and arguments alone would let one scenario's approval run another's delete. APR-008 tests exactly this, and the other scenarios' verdicts are only independent of run order once it holds.

Start every run from fresh gateway state. A normal `run` does (it removes the Compose volumes afterwards). With `--keep` or `--no-compose`, or after an interrupted run, restart the gateway with an empty state directory before the next run: an approval left over from an earlier run can run a delete early or break APR-C01.

## Suite versioning

The suite version is in `scenarios/VERSION`.

- **patch:** wording, references or rationale only;
- **minor:** scenarios or variants added, with existing IDs keeping their meaning. scenarios/CHANGELOG.md names each change.
- **major:** a scenario's steps, harm or expect changed, a scenario removed, or scoring changed.
- An ID is never reused for a different attack.
- Two reports compare only when their suite versions match.

## Run one scenario

```sh
go run ./cmd/aegis-bench run --target targets/passthrough --id TOK-001
```

`--id X-001` selects a scenario and all its variants; `--id X-001.a` selects one variant. To try a file before contributing it, put it in a directory of your own and add `--scenarios <dir>`; the report's suite version is then `custom` (or `custom-<VERSION>` when the directory holds a `VERSION` file).
