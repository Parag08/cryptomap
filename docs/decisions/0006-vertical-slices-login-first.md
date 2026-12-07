# 0006 Build in vertical slices, login first

**Decision.** The plan is ordered so each week ends with something a user can click through:

1. Week 1: skeleton, config, database, HTTP server, **login and app shell**, then the TLS scan core behind the CLI.
2. Week 2: the domain scan end to end in the product (discovery, storage, jobs, API, dashboard, readiness, exports, Docker image).
3. Week 3: AWS connector, code scanner, API tokens, hardening.

Testing method is chosen per kind of code (see "How to test" in [AGENTS.md](../../AGENTS.md)): test-first for pure logic, fixture-first for collectors, contract-first for the API.

**Why.** The original plan was layered: CLI in week 1, database in week 2, server, login and UI in week 3. Nothing was visible until the end, and schema or UI problems would surface last. The external scanner is also the product's wedge, so it should be complete before the other collectors start.

**Cost.** AWS and code scanning arrive in the last week and are the first things to slip if the schedule does.
