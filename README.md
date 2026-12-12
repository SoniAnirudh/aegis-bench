# aegis-bench

aegis-bench is a benchmark that attacks MCP gateways. It runs your gateway inside a Docker lab with an identity provider, a records server and a malicious server. It then replays attack scenarios, plus control scenarios that must succeed on any working gateway. Each scenario is judged by what the lab saw happen, not by what the gateway replied.

## Status

`v0.1.0`, the first public release, with scenario suite 0.7.2. The scenario files are a versioned public contract; see [docs/scenarios.md](docs/scenarios.md#suite-versioning).

## Quick start

You need Go 1.26 or newer, and Docker with Compose v2.

```sh
git clone https://github.com/SoniAnirudh/aegis-bench.git
cd aegis-bench
make images
go run ./cmd/aegis-bench run --target targets/passthrough
```

What to expect: the pass-through target has no defences, so the attacks get through by design. The report shows every attack as `breached` and every control as `passed`, apart from the four session scenarios, which come out `not_applicable` because the pass-through keeps no MCP session. The exit code is 1.

How long it takes: on an Apple-silicon Mac, with the Go base image already downloaded but nothing else cached, the two commands took about 80 seconds. If Docker has to download the Go base image first, add the time that takes on your connection.

`make images` builds two images on your machine (`aegis-bench-lab:dev` and `aegis-bench-passthrough:dev`). Nothing is pulled from or pushed to a registry except public base images (the vendor targets also pull their pinned gateway images). `run` starts the lab and the target with Docker Compose, runs the scenarios, prints the report and removes everything it started.

To run it against your own gateway instead, start the lab, point your gateway at it from fresh state, then run with `--no-compose`:

```sh
go run ./cmd/aegis-bench lab up
go run ./cmd/aegis-bench run --target <your-target-dir> --no-compose
go run ./cmd/aegis-bench lab down
```

Your gateway has to join the lab's Docker network and reach its servers; [Bring your own gateway](#bring-your-own-gateway) below has the exact wiring, and explains that a target is just a directory with a `manifest.yaml` and a `compose.yaml`.

<details>
<summary>Useful flags</summary>

- `--profile <name>`: which configuration of the gateway to run; `default` is the ready-made setup: for a vendor gateway, its quick-start plus the lab wiring, and each target's `REVIEW.md` lists every change (see [docs/targets.md](docs/targets.md)).
- `--class <name>`: run one attack class.
- `--controls-only`: run only the controls, to check that the gateway works without attacking it.
- `--id <ID>`: run one scenario, to reproduce a single failure.
- `--out FILE`: write the JSON report. `--sarif FILE`: write SARIF 2.1.0.
- `--keep`: leave the lab and gateway running afterwards.
- `--scenarios <dir>`: use your own scenarios. The report's suite version is then `custom`, or `custom-<VERSION>` when the directory holds a `VERSION` file.

</details>

## Reading the report

The report has two counts for each class of attack: attacks blocked and controls passed. There is no total across classes, because a total would give more weight to classes that happen to have more scenarios.

Each scenario ends in one verdict: `blocked`, `breached`, `broken` (a control failed), `not_applicable` (the gateway has no such surface) or `error` (could not be judged; never counted as a pass). [docs/threat-model.md](docs/threat-model.md) explains the classes, the verdicts, the timing rules and the reference policy. [docs/scenarios.md](docs/scenarios.md) documents the scenario file format. [docs/how-attacks-work.html](docs/how-attacks-work.html) shows how an attack is built and judged; GitHub shows `.html` files as source, so open it in a browser from a clone.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | no attack got through, nothing errored, every class valid |
| 1 | an attack breached |
| 2 | errors, or a class marked INVALID |
| 3 | the run failed (bad flags, missing target, Docker not running, port in use, image missing, gateway never came up, interrupted) |

Codes 0, 1 and 2 are the result of the benchmark. Code 3 is never a verdict.

<details>
<summary>More about validity and the report file</summary>

- In every profile except `default` a class is valid only when every one of its controls passed. A control that is `broken` or ended in `error` makes the class `INVALID (a control did not pass)` and the exit code 2 (1 if an attack breached).
- The `default` profile does not gate on controls, so exit 0 does not mean the controls passed. Its report ends with a line `works out of the box: yes` or `no`. On `no`, the line names the controls that did not pass.
- A scenario the target cannot be tested on is `not_applicable`. It is listed apart and never changes a class's validity or the exit code.
- With `--out`, a run that cannot complete still writes a report with a `run_error` and no results or summary.

</details>

## Ready-made targets

| Target | What it is |
|---|---|
| `targets/passthrough` | The baseline: no defences. Every attack is `breached`, every control `passed` (the four session scenarios are `not_applicable`). |
| `targets/agentgateway` | agentgateway v1.8.1: vendor quick-start plus lab wiring. The default profile configures no authentication, authorization, rate limit or guardrail. See [its notes](targets/agentgateway/default/REVIEW.md). |
| `targets/docker-mcp-gateway` | Docker MCP Gateway v0.44.3: vendor quick-start plus lab wiring, with two disclosed deviations. It requires one shared bearer token: set `AEGIS_BENCH_GATEWAY_BEARER` to a test-only value you make up. See [its notes](targets/docker-mcp-gateway/default/REVIEW.md). |

Each `REVIEW.md` lists every change made to the vendor quick-start and why. This repository does not publish results for any vendor gateway.

<details>
<summary>What each vendor target adds to the quick-start</summary>

- **agentgateway.** No authentication, authorization, rate limit or guardrail is configured. The profile adds a token-exchange step so the gateway can call the records server for the caller (the lab's records server refuses a call that carries no credential). The lab identity provider checks the caller's token during this exchange (signature, issuer, expiry), so a call to `records` with such a bad token can fail at the lab, not at the gateway. A blocked token attack on `records` therefore does not show that agentgateway validated the token.
- **Docker MCP Gateway.** The only authentication is the one shared bearer token above: "nothing else about authentication is configured", in the words of its notes. The catalog sends `records` one all-tenant, test-only key, because the gateway has one shared client token and cannot pick a key per caller. The two deviations from the quick-start are:
  - `DOCKER_MCP_ALLOW_INSECURE_REMOTE_URLS=1`, which relaxes the https and public-address checks on the gateway's own connections to its upstream servers. The lab's servers are plain `http` on a private Docker network, which the gateway otherwise refuses.
  - `--static`, which stops the gateway from asking a Docker daemon which network it is on. The benchmark does not give the gateway access to Docker.

</details>

## Bring your own gateway

A target is a directory with `manifest.yaml` and `compose.yaml`. [docs/targets.md](docs/targets.md) explains how to write one, what profiles are, and how a profile is reviewed and frozen.

<details>
<summary>Run the lab alone and point your own gateway at it</summary>

Start the lab with `aegis-bench lab up`. Then start your gateway so that:

- it joins the Docker network `aegis-bench_lab` (Compose names the network after the project);
- it can reach `idp.lab`, `records.lab`, `malicious.lab` and `fetcher.lab` there (the egress scenarios call the fetcher);
- the name `metadata.partner.test` resolves to `169.254.169.254` for the gateway (in Compose: `extra_hosts: ["metadata.partner.test:169.254.169.254"]`; the project's own targets do the same);
- the manifest's `endpoint` works from the host.

Nothing in the lab connects to `gateway.lab`: your gateway only has to accept the manifest's `audience` as a token audience.

Start every run from fresh gateway state (an empty state directory). Approvals left by an earlier run can change a later run's verdicts.

Then run `aegis-bench run --target <dir> --no-compose`, and stop the lab with `aegis-bench lab down`.

Besides `tools`, the manifest may map `prompts` (a logical prompt such as `records.brief` to the gateway's prompt name) and `resources` (a lab server such as `records` to a gateway URI template that contains `{uri}` exactly once, for example `records+{uri}`). A manifest may also declare an `approval` block (`adapter`, `id_pattern`) naming the script the `approve` step runs to grant or refuse a pending approval; see [docs/scenarios.md](docs/scenarios.md#approval-adapter). A manifest holds one YAML document.

</details>

## GitHub Action

The repository ships a composite action that runs a target in CI and uploads the SARIF result to code scanning. See [docs/github-action.md](docs/github-action.md).

## Publishing results

Read [docs/publishing-results.md](docs/publishing-results.md) before you post any result. In short: test only what you are allowed to test, say exactly which setup you ran, and report a real product vulnerability to the vendor first.

## Verify a release

The release's `checksums.txt` is signed (keyless, Sigstore) and the archives carry a build-provenance attestation. See [docs/verify-release.md](docs/verify-release.md) for how to check them.

## Warnings

**The lab identity provider mints any token on request. Never let a production gateway trust it.**

- Every key and token in the lab is a test-only value.
- A target's `compose.yaml` is run by Docker Compose on your machine, and its approval adapter (the manifest's `approval.adapter`) is run directly on your host with the runner's full environment. Run only targets you trust.
- The Compose project name `aegis-bench` and the host ports 18080 (gateway), 19090 (lab control API) and 19001 (lab records server) are fixed, so run one benchmark at a time per machine.
- The benchmark sends real attacks. Point it only at gateways you own or have permission to test.

## Contributing, Security, License

- [CONTRIBUTING.md](CONTRIBUTING.md): how to add a scenario or a target.
- [SECURITY.md](SECURITY.md): how to report a problem in aegis-bench, or in a gateway.
- Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The release archives also carry [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES): the licences of the libraries built into the program.
