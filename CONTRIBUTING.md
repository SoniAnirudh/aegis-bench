# Contributing

Thank you for helping. By contributing you agree that your work is licensed under Apache-2.0, the same licence as the project. There is no CLA.

Sign off each commit with `git commit -s`. This adds a `Signed-off-by:` line, which says you agree to the [Developer Certificate of Origin](https://developercertificate.org/): you wrote the change, or otherwise have the right to submit it under the project's licence.

## Adding a scenario

1. Write the scenario file against [scenarios/scenario.schema.json](scenarios/scenario.schema.json). The ID rules and every field are in [docs/scenarios.md](docs/scenarios.md).
2. Every attack class must keep at least one control, a legitimate request that must succeed.
3. Run `make vet test`.
4. Run the end-to-end test against the pass-through target (`AEGIS_BENCH_E2E_TARGETS=passthrough make e2e`): every attack should be `breached` and every control `passed`, except the four session scenarios (SESS), which are `not_applicable` there.
5. A new scenario ID needs its expected verdict added to `targets/passthrough/expected.yaml`; the end-to-end and runner tests fail without it.

## Adding a target

Follow [docs/targets.md](docs/targets.md). For a target you keep outside this repository, set `AEGIS_BENCH_E2E_TARGET_DIRS` so the end-to-end test can find it.

## Before you open a pull request

- Keep changes small and focused.
- Start each new Go file with a copyright line and `// SPDX-License-Identifier: Apache-2.0`, like the other files.
- If you add or update a dependency, run `make notices` to refresh [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
- Use plain words in docs. Put technical detail in a collapsible `<details>` block.
- Do not add results or scores of a vendor gateway.
