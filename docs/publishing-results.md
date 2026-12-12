# Publishing results

A benchmark result can hurt someone if it is wrong or posted carelessly. Please follow these rules when you share one.

## 1. Test only what you are allowed to test

Run aegis-bench against gateways you own, or have clear permission to test, and run it only in the lab. The attacks are real. Never point it at a production system or at someone else's service.

## 2. Say which setup you ran

A result without its setup cannot be checked. Always give:

- the gateway name and version, and the profile;
- the run ID;
- the suite version;
- the configuration hash.

All of these are in the JSON report (`run --out report.json`), under `run`: `run.gateway.name`, `run.gateway.version`, `run.config.profile`, `run.run_id`, `run.suite.version` and `run.config.hash`. If you changed the gateway's configuration, say how.

## 3. Report a real vulnerability to the vendor first

If a result looks like a vulnerability in a real product, and not a gap in a default quick-start setup, tell the vendor's security contact before you post it. Then wait. Wait at least 30 days, longer if the vendor is working on a fix. A breach in a default setup is often a missing setting, not a bug, so read the target's `REVIEW.md` first.

## 4. Do not publish results about an employer's setup without permission

Do not post results about your employer's, or your client's, gateway or configuration unless they have said you may.

## Found a problem in aegis-bench itself?

See [SECURITY.md](../SECURITY.md).
