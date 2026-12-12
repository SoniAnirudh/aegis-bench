# GitHub Action

Run the benchmark in your own workflow and send the results to code scanning.

```yaml
name: gateway-security
on:
  workflow_dispatch:
  schedule:
    - cron: "17 3 * * 1"
permissions:
  contents: read
  security-events: write
jobs:
  bench:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v4
      - uses: SoniAnirudh/aegis-bench@v0.1.0
        with:
          target: deploy/bench-target   # a directory in your repo with a manifest.yaml
          fail-on-breach: "true"   # the default is "false"
```

The target directory describes how to start your gateway; see [targets](targets.md).
Use `builtin:<name>` to run one of the targets shipped with aegis-bench. Built-in targets: `passthrough`, `agentgateway`, `docker-mcp-gateway`. The last needs a test-only `AEGIS_BENCH_GATEWAY_BEARER` in the job's `env`, for example from a repository secret; without it the run fails with exit code 3.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `target` | required | `builtin:<name>`, or a directory with a `manifest.yaml` (relative paths start at the workspace) |
| `profile` | the manifest's first profile | profile to run |
| `args` | empty | extra arguments for `run`, split on whitespace; there is no quoting, so an argument cannot contain a space |
| `fail-on-breach` | `false` | fail the job when an attack got through, the run had errors, or a class was invalid |
| `upload-sarif` | `true` | upload the SARIF file to code scanning |

Outputs: `exit-code`, `sarif-file`, `report-file`. The SARIF file (`aegis-bench.sarif`) and the JSON
report (`aegis-bench-report.json`) are written to the workspace root.

Exit codes: 0 no attack got through, nothing errored and every class was valid; 1 an attack breached; 2 errors or an invalid class;
3 the run failed. A run that failed (3) always fails the job; 1 and 2 fail it only when
`fail-on-breach` is `true`. The action needs Docker on the runner (the default
`ubuntu-latest` has it).

## Things to know

- Code scanning uploads are free on public repositories. Private repositories need
  GitHub Code Security (part of GitHub Advanced Security); without it, set `upload-sarif: "false"`, because the upload would fail the job.
  On a private repository the upload also needs `actions: read`.
- For a `builtin:<name>` target, the SARIF location is the target's manifest inside the downloaded action,
  outside your repository. The results still upload, but code scanning shows them without a file link.
- The job log and the SARIF file hold your results. On a public repository they are public.
  See [publishing results](publishing-results.md) before you share them.
- `--official` runs need a git checkout of aegis-bench, not the action: the action is
  downloaded without git metadata, so its images are labelled `unknown`.
