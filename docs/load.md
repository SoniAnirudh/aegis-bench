# Load mode

`aegis-bench load` measures what a gateway adds to a call. It scores nothing: the report has no total, no ratio and no grade, and a load run has no place in the report's "At a glance" table.

```
aegis-bench load --target DIR [--profile P] [--concurrency 1,8,32] [--warmup 10s] [--duration 60s] [--out FILE.json]
```

`--profile` defaults to the manifest's first profile, as `run` does. There is no `--keep` and no `--no-compose`: a load run starts and stops its own stack, because a number measured on a gateway that has served earlier traffic is not a number another run can reproduce.

A target is measurable when its manifest has a `load` block:

```yaml
load:
  service: gateway            # the compose service to sample; default "gateway"
  off_profile: off            # a directory in the target; it need not be listed in `profiles`
  on_description: ...         # what is on in the measured profile
  off_description: ...        # what is on in the off profile
  added_p99_goal: 10ms        # optional: the added p99 the gateway aims for
```

The pass-through target (`targets/passthrough`) is the smallest working example:

```yaml
load:
  off_profile: default
  on_description: "no policy, no audit"
  off_description: "no policy, no audit"
```

It measures the pass-through against itself, so the added latency is the cost of the load harness alone. Try it with `aegis-bench load --target targets/passthrough --concurrency 1,8`.

To make your own target measurable, add a `load` block to its `manifest.yaml`:

- `off_profile` and the two descriptions are required. `service` defaults to `gateway`.
- `added_p99_goal` is optional. It is a Go duration and must have a unit (`10ms`, not `10`). It must be at least `1ms`, and a negative value is refused. When it is set, the speed report compares the measured added p99 against it and says whether the gateway met the goal. When it is left out, the report shows no goal.
- Set `display_name` at the top of the manifest if you want the report to name the gateway something other than the folder name.

`off_profile` is checked apart from `profiles`, so it never becomes a profile `run` accepts. It may name a scored profile (a gateway whose protections cannot be switched off can name its `default` profile). The two descriptions are required: they are printed beside every number so a reader knows what was switched on.

## Method

For each profile (the measured one, then the off profile) and each concurrency level, two phases run one after the other with the same workload:

1. a **direct** phase: each agent calls `list_records` on the lab's records server at `http://127.0.0.1:19001/mcp`, with the test-only key of its tenant;
2. a **gateway** phase: each agent calls `records.list` through the gateway, by the name the manifest maps (`list_records` for the pass-through), with its own token.

**Added latency is the difference of two unpaired percentiles.** Added p50 is the gateway p50 minus the direct p50, and added p99 is the gateway p99 minus the direct p99. The raw percentiles (p50, p90, p99, max) of both phases are reported too, so a reader can recompute. The two phases are not paired call by call.

- **Agents.** Each agent has the subject `load-<n>`, the client `load-agent`, tenant-a for even `n` and tenant-b for odd `n`, a token minted for each profile's fresh gateway, with `expires_in: 3600`, and an MCP session of its own, opened before the phase and closed after it. Each agent calls in a loop with no pause.
- **Warm-up.** The first `--warmup` of each phase is not counted. A call counts only when it starts in the measured window (`--duration`).
- **Latency** is the wall-clock time of a completed successful call. Percentiles are exact (nearest rank over the sorted latencies), not binned.
- **Errors.** A call that fails (a transport error, a non-2xx status, a JSON-RPC error, an `isError` result or the 30 s timeout) counts in the error rate and never in a latency. The first failure's text is kept in the report.
- **Throughput** is successful calls divided by the measured duration.
- **CPU and memory** of the gateway container are read with `docker stats --no-stream --format '{{json .}}'` once a second during the gateway phase's window. The container is found with `docker compose -p aegis-bench ps -q <service>`. `docker stats --no-stream` takes one to two seconds per call, so CPU and memory are sampled about every two to three seconds, not once a second. CPU is reported as mean and maximum, memory as maximum. When docker cannot be sampled (no `docker` binary, no container, unreadable output) both are `null` and `stats_unavailable` says why; latency is still reported. Direct phases have no container to sample.
- **Host.** The CPU model (`sysctl -n machdep.cpu.brand_string` on macOS, `/proc/cpuinfo` on Linux), the logical CPU count, total memory, and whether Docker runs in a VM (`docker info --format '{{.OperatingSystem}}'` contains `Docker Desktop`).

**The VM caveat.** On Docker Desktop the gateway runs in a Linux VM, and the lab's direct port is published through the same VM. Both paths cross the same port forwarding, so the added latency is a fair difference, but the absolute latencies and the CPU percentages are those of a VM on a laptop. They are not those of a server. The report says whether Docker ran in a VM.

## A fresh gateway, a reset lab

Before each profile, `docker compose -p aegis-bench down -v --remove-orphans` runs and the stack is started again, so every profile starts from a gateway that has served nothing. After the last phase, `down -v` runs once more, also when the run fails.

The lab is reset (`POST /reset`) before every phase, so no phase meets the records, counters or events of the one before.

## Choosing the off profile

The off profile should switch off what you want to price (policy, rate limits) and keep the rest. If the audit log or another always-on feature stays on in the off profile, the added latency between the two profiles understates what that feature costs. That is the conservative direction, and the `on_description` and `off_description` texts say what is on, so a reader can tell.

Keep the load workload inside what the gateway allows. If a rate limit refuses the load agent's calls, the refusals count as errors and not as latencies, and the gateway looks faster than it is. Put rate limits only on tools the load agent does not call (it calls `records.list`), or leave rate limits out of the measured profile.

## What the measured cost includes

Whatever a gateway does on each call is part of the cost a call pays, and so of the added latency reported here: checking that the tool exists, reading its declaration, resolving URL arguments, writing the audit entry. Nothing is subtracted.

## The report

`--out` writes JSON (schema `aegis-bench.load/v1`): the run manifest, the host, the workload, the warm-up and duration, and for each profile its name, `what_is_on`, its own configuration hash and provenance, and a point for each concurrency with the direct and gateway phases and the added p50 and p99. Durations are in nanoseconds. Free texts are redacted like a run report's, and an empty list is `[]`.

`aegis-bench report [--html FILE] FILE.json...` accepts load reports beside run reports, telling them by `schema`. The HTML page gains a section titled "How much slower is it with a gateway?" before "How we tested". When the manifest sets `added_p99_goal`, the speed report compares the measured added p99 against it and says whether the goal was met.
