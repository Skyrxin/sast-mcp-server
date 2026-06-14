# Architecture

A high-level map of how SAST MCP Server is put together. For day-to-day rules
and conventions see `CLAUDE.md`.

## Big picture

```
AI agent ──MCP──> server.py (@mcp.tool functions)
                     │   ├─ auth (scope gate + audit log)
                     │   ├─ config (validated settings)
                     │   └─ output_format: markdown | json
                     ▼
            aggregator.run_all_scanners  ──>  scanners/*  (subprocess CLIs)
                     │                              │
                     ▼                              ▼
            dedup + metadata merge          Finding model (typed)
                     │
        ┌────────────┼───────────────┬───────────────┬───────────────┐
        ▼            ▼               ▼               ▼               ▼
     cache.py     sarif.py       reporting/      integrations/    enrichment/
   (baselines)  (SARIF+taxa)  (SBOM, HTML)   (DefectDojo, GitHub, (AST ctx, ignore,
                                              GitLab, Slack, Teams, patch, metadata)
                                              Jira)
```

## Layers

### Entry point — `server.py`
Builds the `FastMCP` instance and registers every `@mcp.tool()`. Each tool is
wrapped with `@audited(<scope>)`, which authenticates the caller (via `auth.py`),
enforces the required scope, and writes a structured JSON audit record to stderr.
Tool functions stay directly callable, so tests `await` them as plain functions.
`register_resources` / `register_prompts` wire up MCP Resources and Prompts.

### Configuration — `config.py`
A single validated `Settings` object loaded once from the environment (timeouts,
cache TTL/caps, HTTP retry/timeout, log level). Secrets are exposed as live
properties so rotation needs no restart. Other modules import `get_settings()`
rather than reading `os.environ` directly.

### Authentication — `auth.py`
Three modes: none (stdio local trust), static API key, or HMAC-SHA256 JWT with
`scopes`/`exp` claims. `authorize(provider, token, scope)` is the pure,
testable gate used by the server's `@audited` wrapper.

### Scanner plugins — `scanners/`
Each scanner subclasses `BaseScanner` with a `name`, optional `version_command`
(surfaced by `list_scanners` via `get_version()`), `check_dependency()`, and
`scan()`. `factory.py` is the single registration point. Parsers populate
enterprise metadata (CWE/CVSS/OWASP/references/remediation) where available.

### Aggregation — `aggregator.py`
Runs available scanners concurrently with per-scanner error isolation, then
deduplicates by `finding_hash` (keeping higher severity / richer data flow) and
**merges metadata** from collapsed duplicates so cross-scanner enrichment is
preserved. Sorted CRITICAL-first.

### Finding pipeline — `models.py` + `enrichment/`
`Finding` is the typed unit. `enrichment/` provides AST context, git-diff
filtering, ignore-list management, metadata normalization, and AI patch
prompt/apply helpers.

### Outputs
- `sarif.py` — SARIF 2.1.0 export (with a CWE taxonomy + `taxa`, and
  cvss/references/remediation in properties) and parsing (CodeQL ingest).
- `reporting/` — CycloneDX SBOM/VDR (`sbom.py`) and a standalone HTML executive
  report (`html.py`).
- `cache.py` — JSON scan cache with named baselines, atomic writes, TTL expiry,
  and a size cap; powers `compare_baseline` and `evaluate_policy`.

### Integrations — `integrations/`
All outbound HTTP goes through `_http.py` (`post_with_retry`: retries, backoff,
timeouts). DefectDojo + GitHub (SARIF upload, PR comments), GitLab (MR notes),
Slack/Teams (webhooks), Jira (issue creation). Credentials are environment-only.

### CI gate
`evaluate_policy` runs `scan_all`, applies severity thresholds and an optional
"no new vs. baseline" rule, and returns an explicit PASS/FAIL verdict — the
integration point for blocking a pipeline.
```
