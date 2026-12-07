# 0001 Organization-scoped schema and real user accounts from the first migration

**Decision.** Every table carries `org_id` (directly or through its parent) and every unique key includes it. Users, sessions and API tokens are database tables. Phase 1 still runs one organization and has no self sign-up; users are created from the CLI.

**Why.** The original plan had a single admin whose password hash came from an environment variable, and no organization column. Hosting several organizations is planned for Phase 2, and adding `org_id` later means rewriting every table, unique key and query after data exists. A real `users` table costs little now and makes login the first thing built.

**Cost.** Every query takes an organization argument from day one, and tests must cover cross-organization access.

**Replaces.** `CRYPTOMAP_ADMIN_EMAIL` and `CRYPTOMAP_ADMIN_PASSWORD_HASH`.
