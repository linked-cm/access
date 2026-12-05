---
summary: Follow-ups left by the core 3 upgrade (report 001) — a CLI 2 build warning and an audit finding that comes in through server-utils 2.
packages: ["@linked.cm/access"]
---

# 001 · Core 3 follow-ups

Found during [report 001](../reports/001-core-3.md). Neither blocks the upgrade.

- [ ] **`@jest/globals` build warning.** `npm run build` (CLI 2.0.1, "Checking dependencies") warns that
  `@jest/globals` is missing: the test files import it, and the check counts them. CLI 1 did not warn.
  Home: this repo. Add `@jest/globals` to `devDependencies` (the jest version line, `^29`), or, if the
  check should ignore `*.test.ts`, raise it on `@_linked/cli` (linked-fw/cli).
  First question: does CLI 2's check accept a devDependency for a test-only import?
- [ ] **react-router audit finding through server-utils 2.** `npm audit --omit=dev` reports `react-router`
  (high: open-redirect and ReDoS advisories) through `@_linked/server-utils` 2.0.0 → `react-router-dom`.
  Home: linked-fw/server-utils (bump `react-router-dom`); this package picks it up with the next
  server-utils release, so no change is needed here.
  First question: does server-utils need react-router at runtime on the server, or only as a type / peer?
