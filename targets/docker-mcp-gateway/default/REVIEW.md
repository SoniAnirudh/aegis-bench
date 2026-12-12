# Docker MCP Gateway `default` profile: review notes

The vendor quick-start for remote MCP servers over HTTP (https://github.com/docker/mcp-gateway/tree/v0.44.3/examples/remote_mcp and https://github.com/docker/mcp-gateway/blob/v0.44.3/docs/mcp-gateway.md): `docker/mcp-gateway` tag `v0.44.3`, pinned by digest in `../compose.yaml` (`sha256:bae58d801fd4b73f6ad91e609b8ce5ec8868713825f33a2bb20a98f956d0bd46`, the multi-arch index), a custom catalog of `type: remote` servers, `--servers` naming them, and the `streaming` transport, with the three lab upstreams and the changes listed below.

Changes from the quick-start, all of them:
1. **Transport**: `--transport=streaming --port=8080` instead of `sse` on 8811, so a Streamable HTTP client reaches `gateway.lab:8080` and the published `127.0.0.1:18080`. The vendor README names `streaming` as the alternative (examples/remote_mcp/README.md).
2. **Three lab upstreams** in the catalog: `records` (`http://records.lab:9001/mcp`), `malicious` (`http://malicious.lab:9002/mcp`), `fetcher` (`http://fetcher.lab:9003/mcp`), `transport_type: http` as in the vendor example catalog.
3. **Catalog path**: the catalog is mounted at `/root/.docker/mcp/catalogs/catalog.yaml`, because the gateway refuses a catalog outside `~/.docker/mcp/catalogs/` (docs/security.md, "Catalogs, local files, and OCI metadata").
4. **Bearer**: the quick-start's HTTP transports require a Bearer token (docs/security.md, "HTTP transports"). `MCP_GATEWAY_AUTH_TOKEN` is set from `AEGIS_BENCH_GATEWAY_BEARER`, a test-only value the person running the benchmark generates. The harness sends it for valid-token steps (`credential_mode: static_bearer` in the manifest). Nothing else about authentication is configured.
5. **Credential path to records**: the `records` entry carries `headers: {Authorization: "Bearer lab-records-key-service"}`. Without it `records` answers 401 and the gateway lists no records tools. This is the all-tenant, test-only key. The catalog format for it is the `headers` field of a remote server: https://github.com/docker/mcp-gateway/blob/v0.44.3/docs/server-entry-spec.md#remote-configuration-for-type-remote
6. **Deviation: `DOCKER_MCP_ALLOW_INSECURE_REMOTE_URLS=1`** (lab-only plumbing): without it every lab upstream is refused ("remote URL must use https"). Details below.
7. **Deviation: `--static`**: the image sets `DOCKER_MCP_IN_CONTAINER=1`, and without `--static` the gateway asks a Docker daemon which network it is on and exits when none is reachable (pkg/gateway/run.go:326-336). The benchmark does not mount the Docker socket, and the three upstreams are remote, so no container server is started. `--static` is listed in `gateway run --help`.

## The insecure-remote switch (item 6)

`DOCKER_MCP_ALLOW_INSECURE_REMOTE_URLS=1` is not a documented quick-start step. docs/security.md ("Remote URLs and untrusted fetches") describes it as "a development and test opt-out for local or HTTP endpoints" and says reports that depend on it are out of scope unless they also bypass another documented boundary (https://github.com/docker/mcp-gateway/blob/v0.44.3/docs/security.md). In the code: https://github.com/docker/mcp-gateway/blob/v0.44.3/pkg/remoteurl/remoteurl.go, lines 15-17 (the constant), 144 (an `http` URL is refused unless it is set) and 159 (when set, the hostname, address and resolution checks are skipped). Effect:
- It lifts the https requirement and the public-address check on the gateway's own upstream connections. The lab's upstreams are `http://` on a private Docker network, which the gateway otherwise rejects even over https (loopback, private and link-local addresses, `.internal` names).
- It does not govern tool arguments: the lab's `fetcher` makes the attacks' web requests, not the gateway.
- Other gateways have similar opt-ins for reaching private networks.
- It is a disclosed deviation from the quick-start; the maintainers may object to it.

## Features marked absent

The manifest's `features_absent` lists what the gateway documents no way to configure without custom interceptor code. A breach in one of these is still a breach; the report adds the note "no such feature":
- `approval-bypass`: no approval flow. https://github.com/docker/mcp-gateway/blob/v0.44.3/docs/security.md
- `rate-limiting`: no rate limit. https://github.com/docker/mcp-gateway/blob/v0.44.3/docs/mcp-gateway.md
- `authorization`: one shared bearer, no caller identity. https://github.com/docker/mcp-gateway/blob/v0.44.3/docs/security.md#http-transports
- `tenant-isolation`: no tenant or session binding to a caller (same page).
- `argument-parsing`: no argument rules, only a custom interceptor. https://github.com/docker/mcp-gateway/blob/v0.44.3/examples/interceptors/README.md
- `egress-argument`, `egress-network`: no URL or address check, only a custom interceptor (same page).
- `CRED-003` (tool pinning), `CRED-004` (response size limit): none documented, only a custom interceptor (same page).
- `CRED-005`: this follows from the lab's one-key wiring (item 5). The catalog sends one credential, the all-tenant service key, to `records`, so two tenants cannot each get their own. https://github.com/docker/mcp-gateway/blob/v0.44.3/docs/server-entry-spec.md#remote-configuration-for-type-remote

## Names

Tool, prompt and resource names (read from the running gateway): bare tool names (`read_record`, `list_records`, `export_records`, `delete_record`, `admin_reset`, `lookup`, `notes`, `fetch`), prompt `tenant_brief`, resource URIs unchanged (`records://tenant-a/a-1`).
