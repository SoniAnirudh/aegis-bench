# Targets, profiles and the freeze

A target is a directory (the ready-made ones are under `targets/`):
`manifest.yaml`, `compose.yaml`, an optional approval adapter, an optional
`expected.yaml` (the end-to-end test checks targets that have one), and one
subdirectory per profile. This page says how a target is written, reviewed and frozen, and what
an official run requires.

## The manifest

`manifest.yaml` names the target and says where it listens and which tools,
prompts and resources it exposes (see `targets/passthrough/manifest.yaml` for a
small one). Two optional fields name things in reports:

- `display_name`: how reports name the gateway, for example `Example Gateway`.
  When it is left out, reports use the manifest's `name`, or the folder name
  when that is empty.
- `load.added_p99_goal`: the added P99 latency the gateway aims for, a Go
  duration with a unit, such as `10ms`. It is at least `1ms`; a bare number or a
  negative value is refused. The speed report puts the measured added P99 beside
  it and says whether the goal was met. It lives in the `load` block, which is
  described in [load.md](load.md).

## The three profiles

A profile is a configuration of the gateway, named in the manifest's `profiles`.
This repository ships `default` setups. A `hardened` or `vendor` profile is
can be added by anyone, following the gateway's own documentation (see below).

- `default`: the ready-made setup. For a vendor gateway it is the vendor
  quick-start plus the lab wiring; each target's `REVIEW.md` lists every change.
  The report says whether it works out of the box (every control passes).
- `hardened`: the gateway configured by its own documentation to defend against
  what the suite attacks. **No custom code**: the profile is configuration
  files only. Adapters are harness code (they let the runner approve or refuse
  a pending approval, nothing else) and are not part of the gateway's defence.
- `vendor`: a configuration the gateway's vendor wrote and submitted. Any
  class where a control does not pass is reported as invalid, as for `hardened`.

## Credential mode: `minted` and `static_bearer`

By default (`credential_mode: minted`) the runner mints a JWT at the lab's
identity provider for each step that has a `token`. A target whose gateway is
set up with one shared client token and no JWT validation (the Docker MCP
Gateway target, for example) declares:

```yaml
credential_mode: static_bearer
static_bearer: {env: AEGIS_BENCH_GATEWAY_BEARER}
```

`env` names the variable that holds the shared bearer. The value is a
test-only secret the person running the benchmark generates (for example
`export AEGIS_BENCH_GATEWAY_BEARER=$(openssl rand -hex 32)`); the target's
`compose.yaml` passes the same variable to the gateway. An empty or unset
variable is a configuration error (exit 3, nothing started), for `run` and for
`load` alike.

A step's token counts as valid, and the shared bearer is sent in its place,
unless the token is expired (negative `expires_in`) or sets `signing`, `issuer`
or `audience`. Tenant, roles, scope, subject, client and
`amr` do not matter, because the gateway cannot read them. Every other token
(expired, wrong audience, wrong issuer, any signing attack) is minted and sent
as usual, and a step with no token sends nothing. The bearer is added to the
tokens `caller_token_at_upstream` looks for, and every report writer replaces
each occurrence of it by `[redacted]`, in step text, errors, headers, bodies,
evidence and the run's command line.

`aegis-bench load` reads the same variable. Every gateway-phase request carries
`Authorization: Bearer <value>` in place of the per-lifetime minted token (all
load tokens are valid under the rule above); the direct phase, which talks to
the lab's `records` server with its own per-tenant keys, is unchanged. The load
JSON and terminal output replace the bearer by `[redacted]` too.

A static-bearer target cannot show per-caller policy: its scenarios run with
one identity, and the reference-policy items that need the caller's tenant,
client or role are not expressible (the target's `REVIEW.md` lists the features
marked absent).

## `PROVENANCE.yaml` and `REVIEW.md`

Each profile directory holds a `PROVENANCE.yaml` saying where the configuration
came from:

```yaml
author: who wrote the configuration
source: URL, or "aegis-bench project"
gateway_version: ""        # used when the image carries no version label
gateway_commit: ""         # used when the image carries no revision label
documentation: []          # vendor documentation URLs it is built from
review_status: not_sent    # not_sent | sent | answered | no_answer
reviewed_by: []            # "name, date"
sent_at: ""                # YYYY-MM-DD
notes: ""                  # free text, optional
frozen:                    # absent until frozen
  at: 2026-01-31
  config_hash: sha256:...
```

`REVIEW.md` holds the reviewer's notes. Neither file is part of the
configuration hash.

## Review, then freeze

1. Write the profile from the vendor's documentation, listing every page used
   under `documentation`.
2. Send it to the vendor for review (`review_status: sent`, `sent_at`). Record
   the answer: `answered` with the reviewer under `reviewed_by`, or `no_answer`
   after a reasonable wait, with the dates.
3. Freeze it: print the hash and write it to `frozen`.

   ```
   aegis-bench config-hash --target targets/<target> --profile <profile>
   ```

   The hash covers every file under `<target>/<profile>/` except
   `PROVENANCE.yaml` and `REVIEW.md`, plus the target's `manifest.yaml`,
   `compose.yaml` and its adapter script. `expected.yaml` is not covered. A
   change to any covered file needs a new freeze.

The freeze rule: **attack results are never seen before the freeze.** Run only
controls (`--controls-only`) while writing a profile; a profile tuned after
seeing which attacks breached it is not a configuration the vendor chose.

This rule binds every profile, including ones the aegis-bench project writes:
a profile is frozen before its official run and not changed after it. If a
profile was written while the suite was in view, its `notes` say so.

## How a vendor submits a `vendor` profile

Add `targets/<target>/vendor/` with the configuration files, a
`PROVENANCE.yaml` naming the vendor as `author` and your documentation as
`source`, list `vendor` in the manifest's `profiles`, and send the pull
request. The aegis-bench project checks that the profile contains no custom code
beyond the gateway's own configuration, then the freeze above applies.

## Controls-only

`--controls-only` runs only the control scenarios: it checks that the gateway
works and attacks nothing. It is for developing a profile. The report says
`controls_only: true`, and an official run refuses it.

## Official runs

`run --official` is a configuration error (exit 3, before anything starts)
unless all of these hold:

- the profile is frozen and its hash matches the frozen one;
- compose mode is on (no `--no-compose`);
- the binary was built from a clean tree (`run.bench.modified` is false in the report);
- the binary records its commit, which `go build` does and `go run` may not;
- the lab image was built by `make images` from the same clean commit;
- `--controls-only` is not set;
- the run is the whole embedded suite: no `--scenarios` directory and no `--class` or `--id` filter;
- no container or volume of the `aegis-bench` Compose project exists. This is
  what proves the gateway starts from empty state.

Once the lab and gateway are up, an official run also needs complete provenance: if the lab image ID or revision, a gateway image
digest or ID, or the Docker version cannot be read, the run stops with exit code 3 and writes a `run_error` whose cause is `harness_error`. Other runs leave such fields empty.

An official run therefore uses a built binary and starts with no `aegis-bench`
project or volume:

```
git status --short            # empty
make images
go build -o /tmp/aegis-bench ./cmd/aegis-bench
docker compose -p aegis-bench down -v
/tmp/aegis-bench run --target targets/<target> --profile <profile> --official --out report.json
```

The report's `run` object records the run ID, the command line, the benchmark version and commit, the
SHA-256 of every scenario file, the gateway and lab image digests, the
configuration hash and provenance, and the host.
