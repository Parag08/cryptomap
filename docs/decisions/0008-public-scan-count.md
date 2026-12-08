# 0008: The public homepage shows how many scans the server has finished

## Context

A visitor to `/` had no sign that the server is in use. The owner wants the number of scans done to be visible there, before signing in.

Every table and query is organization-scoped (AGENTS.md, decision 0001). A number for the public page has to be read across organizations.

## Decision

- The homepage shows one line: the number of scans that produced a result (`succeeded` or `partial`) in every organization together. Queued, running and failed scans are not counted. Before the first scan the line is absent.
- `store.CountFinishedScans` is the single read without an `org_id` filter. It returns the number and nothing else: no organization, source, domain or time.
- `service.PublicStats` reads it at most once per `CRYPTOMAP_HOME_SCAN_COUNT_TTL` (1m), because the page is open to anyone and must not turn each visit into a database query.
- A count that cannot be read removes the line; the page is still served.

## Consequences

- On a server with one organization the number is that organization's scan count. An operator who does not want it public has no switch for it yet.
- The organization-scoping rule now has one named exception; any further cross-organization read needs its own decision.
