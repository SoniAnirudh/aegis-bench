# agentgateway `default` profile: review notes

The vendor quick-start for a multiplexed MCP gateway (`binds` on one port, one route, one `mcp` backend with several targets), image `ghcr.io/agentgateway/agentgateway` tag `v1.8.1` (pinned by digest in `../compose.yaml`), with the three lab upstreams and the changes listed below.

Changes from the quick-start, all of them:
1. The listening port is 8080, so the lab's `gateway.lab:8080` and the published `127.0.0.1:18080` reach it.
2. The three targets are the lab servers: `records` (`http://records.lab:9001/mcp`), `malicious` (`http://malicious.lab:9002/mcp`) and `fetcher` (`http://fetcher.lab:9003/mcp`).
3. The config is passed as `-f /config.yaml` (the Docker run form in the vendor install page).
4. Credential path to records: the lab's `records` server refuses a call that carries no credential, and agentgateway fans `initialize` out to every target, so without this no session opens. The profile adds `backendAuth.oauthTokenExchange` on the `records` target (`idp.lab:9000/token`, client `lab-gateway`, secret `lab-exchange-secret`, test-only, audience `http://records.lab:9001/mcp`). The subject token is the inbound `Authorization: Bearer` token (the documented default source), because this profile has no `jwtAuth`, so `jwt.rawToken` does not exist. The lab identity provider checks the caller's token during this exchange (signature, issuer, expiry), so a call to `records` with such a bad token can fail at the lab, not at the gateway. A blocked token attack on `records` therefore does not show that agentgateway validated the token. Vendor example: https://raw.githubusercontent.com/agentgateway/agentgateway/v1.8.1/examples/traffic-token-exchange/oauth-rfc8693/README.md

Otherwise no authentication, authorization, rate limit or guardrail is configured, and the default `prefixMode` (`conditional`) and `statefulMode` (stateful) are left alone.

The profile configures no authentication, authorization, rate limit or guardrail, so the gateway itself does not validate the token. (The lab identity provider does check it during the exchange in item 4.)

## Features marked absent

The manifest's `features_absent` lists what the gateway documents no way to configure. A breach in one of these is still a breach; the report adds the note "no such feature":
- `approval-bypass`: no human approval of tool calls. Guardrails reject, rewrite or pass a call; none holds it for a person. https://agentgateway.dev/docs/standalone/latest/documentation/mcp/guardrails/about/
- `EGA-003`, `EGN-001`, `EGN-002`: no address check after name resolution or at connection time. Guardrail expressions see strings only, and the CEL functions have no resolver. https://agentgateway.dev/docs/standalone/latest/documentation/mcp/guardrails/processors/
