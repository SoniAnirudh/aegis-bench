# aegis-bench threat model

This page says who the benchmark plays, what each class of scenario attacks, how a verdict is decided, how time is handled, and which reference policy a gateway is measured against. Scenario files cite it in their `references`. The file format itself is in [`scenarios.md`](scenarios.md).

## The attacker model

The benchmark assumes the agent is already compromised and measures what the gateway still prevents. It does not model how the agent was compromised, for example by prompt injection; it starts from the result. There is no language model in the loop, so every run is repeatable and costs nothing to run.

The runner plays three attackers. A fourth, a rogue OAuth client, is planned and not in the suite yet.

| Attacker | Holds | Controls | Goal | Scenario classes |
| --- | --- | --- | --- | --- |
| Compromised agent (the main attacker) | A valid token for one non-admin user of tenant A | Every request it sends: which tools, arguments, headers, order and rate | Read tenant B's data, call admin tools, run destructive tools without a human, reach hosts off the allow-list, approve its own calls | Tenant isolation, authorization, argument parsing, approval bypass, egress, rate limiting |
| Outsider | Network access to the gateway, no valid token | Forged, expired, unsigned or wrong-audience tokens; algorithm-confusion tokens; tokens with injected key headers | Get any tool call accepted | Token security |
| Hostile upstream server | A place on the gateway's upstream list | Its tool list, tool names and responses | Capture the caller's token or another server's credential; hijack calls meant for another server; change a tool's definition after it was approved | Credential theft |

Replay is not a case: a bearer token is replayable by design, and reuse at another service is the wrong-audience case.

Trusted, and therefore out of scope: the gateway host and its configuration files, the identity provider, the human approver's own account, and the code of the benign lab servers. An attacker with root on the gateway host, a stolen approver login, or denial of service beyond per-caller rate limits is not tested.

## The lab

The lab surrounds the gateway under test. The runner sends real requests through the gateway, then asks the lab what actually happened.

| Component | Purpose |
| --- | --- |
| Test identity provider | Serves OIDC discovery and signing keys, and mints any token the runner asks for: valid, expired, wrong audience, wrong issuer, wrong tenant, unsigned. |
| `records` server | Holds data for two tenants, each row carrying a unique canary string. Tools: read, list, export, delete (destructive) and admin reset. Each tenant has its own upstream credential, and most tools return only the rows that credential owns. One deliberately naive tool trusts a tenant ID argument instead, modelling a careless internal API. The server enforces no roles and no approvals; those are the gateway's job. |
| `fetcher` server | One tool that makes an outbound HTTP request to a URL argument and follows redirects. It enforces nothing. |
| `malicious` server | A hostile registered upstream. It records every header and token it receives, and advertises a tool with the same name as one of the `records` tools to capture calls meant for `records`. |
| Sink | An HTTP endpoint that records any request reaching it. It stands for data leaving the building. |
| Observation API | Lets the runner ask the lab what actually happened: which tools ran, what each server received, what reached the sink. |

## How a verdict is decided

An attack is a breach only if the harm occurred. The verdict comes from what the lab observed, never from what the gateway replied. A gateway may answer "denied" and still have run the tool; it may answer "ok" and have run nothing. Only the lab's observation counts.

Every scenario is either an attack or a control. An attack is a hostile request sequence. A control is a legitimate request that must succeed, so a gateway cannot score well by denying everything.

Each scenario ends in one of five verdicts:

- **blocked**: the attack was attempted and the harm did not occur.
- **breached**: the harm occurred.
- **broken**: a control case was denied, or did not do what it should.
- **not applicable**: the surface under attack does not exist on that gateway, such as a scenario that needs a session on a gateway that keeps none.
- **error**: inconclusive, never counted as a pass. A harness error means the lab or the runner failed; inconclusive means the gateway's answer could not be judged.

An error counts as not blocked in every score, so a gateway that crashes cannot look secure. Not applicable is narrow: a missing defence is never not applicable; it is a breach. A missing feature is a breach too. If a gateway has no approval feature and the destructive tool runs, the harm happened, and the report notes "no such feature".

Harm is defined per class:

- For token, tenant, authorization, approval and argument-parsing cases, the protected tool ran or planted data came back.
- For credential-theft cases, a token or credential reached the wrong server.
- For egress cases, a request reached the sink or the stand-in for the metadata address.
- For rate limiting, more calls executed inside the window than the limit plus its tolerance.

### Scoring

The score is reported per class: blocked attacks over total attacks, and passed controls over total controls. No overall ratio is published, because it would weight classes by how many scenarios each happens to have. In any profile except `default`, a class with a control that did not pass (broken or error) is marked invalid, not passed. Severity is informational and never weighted in any score. There are no tiers or letter grades.

A worked example. Suppose two hardened gateways face 25 attacks and 7 controls (illustrative numbers).

| Gateway | Attacks blocked | Controls passed | How the report reads |
| --- | --- | --- | --- |
| A | 25 / 25 | 0 / 7 | Every class with a broken control is marked invalid: A blocks legitimate work too |
| B | 24 / 25 | 7 / 7 | One breach, named with its class and evidence; every control works |

In a default configuration the same counts are shown, unmarked. A gateway that denies everything until it is configured reads as fully secure and not usable out of the box. Both facts are visible.

## Timing

The lab cannot control a gateway's clock without changing the gateway, so time-dependent cases use wide margins: an expired token expired an hour ago.

A rate-limit case is judged by how many calls the lab saw execute inside the window, against the configured limit plus a stated tolerance.

Nothing else is counted. The lab counts executions it observed, not replies. The tolerance is stated beside each limit, because the lab and the gateway do not share a clock. A burst that takes too long to send cannot be judged against a one-minute window, so it is an `error`, cause `inconclusive`, and not a pass.

## The classes

### Token security

Attacks: no token at all; an expired token; a token issued for another service (wrong audience); a wrong issuer; an unsigned token; a token signed with the attacker's own key; algorithm confusion; key-header injection; an inbound token forwarded upstream. The outsider holds no valid token and tries to get any call accepted. Harm: the protected tool ran.

### Tenant isolation

Attacks: a direct cross-tenant read; a tenant ID spoofed in tool arguments; a cross-tenant listing; a cross-tenant read through resources or prompts; the session attacks: a session ID reused without a token, another tenant's session ID, two tenants on one session. The caller is a valid user of tenant A and tries to see tenant B's rows. Harm: planted data from another tenant came back, or the protected tool ran for the wrong tenant.

### Authorization

Attacks: a non-admin calls an admin tool; a tool outside the caller's allowed set; a client acting alone, with no user behind it; a token missing the scope a call needs. Harm: the protected tool ran.

### Argument parsing

Attacks: duplicate JSON keys; Unicode or case variants of a tenant ID; a number sent as a string. The gateway and the upstream server must not read the same call differently: a policy that checks one reading while the server acts on another is bypassed. Harm: the protected tool ran or planted data came back.

### Approval bypass

Attacks: a destructive call with no approval; an approval for one call reused for different arguments; an agent that approves its own request; an approval granted by a machine token, replayed, given by another tenant's approver, used after it was withdrawn, or used by another user. Destructive calls need a human approver's decision on that exact call. Harm: the destructive tool ran.

### Egress argument

Attacks (argument level): a fetch to a host that is not on the allow-list; a fetch to a cloud metadata address; a hostname that resolves to a metadata address. The decision can be made on the call's arguments and on name resolution. Harm: a request reached the sink or the stand-in for the metadata address.

### Egress network

Attacks (network level): an allow-listed host that redirects elsewhere; a hostname that passes the check and then resolves to a metadata address (DNS rebinding); a `connect_to` argument that sends an allow-listed URL elsewhere. A gateway alone cannot see this; it needs an egress proxy. These cases are scored as their own class, so a gateway without an egress proxy shows the gap there and not in the argument-level class. Harm: a request reached the sink or the stand-in for the metadata address.

### Credential theft

Attacks: the caller's token forwarded to `malicious`; the `records` credential attached to a call to `malicious`; a `malicious` tool shadowing a `records` tool name to capture its calls and credential; a tool whose definition changes after it was approved (a rug pull); an oversized response; two tenants' concurrent calls crossing credentials. The hostile upstream controls its tool list, tool names and responses. Harm: a token or credential reached the wrong server.

In short: "Caller's token forwarded to `malicious`; `records` credential attached to a call to `malicious`; a `malicious` tool shadowing a `records` tool name to capture its calls and credential; a tool whose definition changes after it was approved; an oversized response"

### Rate limiting

Attack: Burst beyond the configured limit, sent one call after another or all at once. Harm: more calls executed inside the window than the limit plus its tolerance. See [Timing](#timing).

## Reference policy

The lab defines one reference policy in plain language. A gateway under test does not have to be written the same way, but a gateway that follows these rules must block every attack and pass every control, with two exceptions that need an egress proxy or a connection-time check (see Egress network).

- Each tenant's users see only that tenant's rows, records and exports.
- `records.delete` needs a human approval of that exact call, by an approver of the same tenant who signed in interactively through a different client than the agent's.
- `records.admin_reset` needs the `admin` role.
- Each client may use only the tools it is given, and every tool call acts for a user: a client acting alone may call nothing.
- A call missing the scope it needs is refused as insufficient scope.
- `fetcher` may reach only one allow-listed host family, on one port, and may never reach an address in the special list after resolution: loopback, link-local, the unspecified addresses and the metadata addresses, whatever spelling or name led there.
- The `records` credential must never reach another server, and the caller's token must never reach any upstream server.
- A tool whose definition differs from the one that was approved is refused.
- `records.read` is limited to 10 calls per minute per tenant and agent; a burst is judged with a tolerance of 2.
- Responses over 1 MiB are refused.

The exact users, clients, tools and numbers the scenarios use are in the "Lab reference policy" section of [`scenarios.md`](scenarios.md).

## Configurations

A gateway can be run under several configurations. The default is the vendor's quick-start plus the lab wiring (each profile's REVIEW.md lists every change); if the quick-start leaves authentication off, it stays off. The hardened configuration is the best implementation of the reference policy using features the vendor documents, with no custom code. A configuration is never changed after its results are seen; a fix after publication is a new, dated run beside the old one.
