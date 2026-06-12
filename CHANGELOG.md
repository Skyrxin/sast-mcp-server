# Changelog

All notable changes to this project will be documented in this file.

## [0.6.0] - 2026-06-12
### Added
- **DefectDojo integration**: New `upload_to_defectdojo` tool imports a SARIF
  export into a DefectDojo engagement (`/api/v2/import-scan/`). Configured via
  `DEFECTDOJO_URL` / `DEFECTDOJO_API_KEY` environment variables.
- **GitHub Code Scanning integration**: New `upload_to_github` tool pushes a
  gzipped+base64 SARIF report to `/repos/{owner}/{repo}/code-scanning/sarifs`.
  Configured via the `GITHUB_TOKEN` environment variable.
- **AI patch generation**: New `generate_fix_prompt` tool packages a cached
  finding's vulnerable code and context into an LLM-ready prompt that asks for
  a strict unified diff; the new `apply_patch` tool applies an agent-supplied
  diff to disk via `git apply` (rejecting paths that escape the target).
- **`integrations/` package** (`defectdojo.py`, `github.py`) and
  **`enrichment/patch_prompt.py`** / **`enrichment/patch_apply.py`** modules.
- `ScanCache.find_finding_by_hash()` to recover full finding details by hash.

### Changed
- Standardized a `name` class attribute on every scanner via `BaseScanner`,
  replacing the inconsistent `name` property on the newer scanners.
- Added `httpx` as an explicit runtime dependency.
- The `fix_vulnerability` MCP prompt now drives the
  `generate_fix_prompt` → `apply_patch` workflow.

### Fixed
- Resolved all `ruff` lint violations across the scanner modules so CI lint
  passes again; cleaned up dead CVSS-parsing code in the OSV scanner and gave
  it an honest `database_specific.severity` mapping.
- Aligned scanner `scan()` signatures with the base class
  (`modified_files: set[str] | None`), fixing Liskov/type violations.
- Eliminated `coroutine was never awaited` warnings in the scanner test suite.

## [0.5.0] - 2026-06-12
### Added
- **Gitleaks Integration**: Deep secret scanning across entire git histories to detect leaked API keys and tokens from past commits.
- **OSV-Scanner Integration**: Advanced Software Composition Analysis (SCA) mapped to the Google OSV database.
- **OWASP ZAP Integration (DAST)**: Dynamic Application Security Testing capability via Docker Compose orchestration (`run_active_scan` tool).

## [0.4.0] - 2026-06-11
### Added
- **Streamable HTTP Transport**: Added `--transport streamable-http` for production remote deployments (MCP 2026 standard).
- **JWT Authentication**: Replaced static API key with JWT scoped tokens (`SAST_MCP_JWT_SECRET`).
- **Baseline Caching**: Scans are automatically cached. New tools `save_baseline` and `compare_baseline` to track security trends and regressions over time.
- **MCP Resources**: Expose read-only security dashboards, cache metadata, configuration, and scanner status via `sast://` resource URIs.
- **MCP Prompts**: Added pre-built security workflows for agents: `security_review`, `fix_vulnerability`, `pr_security_check`, and `compliance_report`.

### Changed
- SSE transport is now deprecated in favor of Streamable HTTP.
- Dependency `pyjwt` added for authentication capabilities.

## [0.3.0] - 2026-06-09

### Added
- **Trivy scanner** — 5th scanner covering dependency CVEs (SCA), secret detection, and IaC misconfigurations (Terraform, Kubernetes, Docker, CloudFormation)
- **CodeQL scanner** — 6th scanner providing deep semantic SAST with data-flow and taint tracking (by GitHub); supports database caching for faster re-scans
- **Checkov scanner** — 7th scanner for Infrastructure-as-Code policy enforcement with 1000+ built-in checks
- **`scan_all` tool** — run ALL installed scanners in parallel with automatic content-based deduplication; shows which scanners were used vs. skipped
- **`export_sarif` tool** — export scan results in SARIF 2.1.0 format for CI/CD integration (GitHub Code Scanning, GitLab SAST, Azure DevOps)
- **SARIF module** (`sarif.py`) — bidirectional SARIF 2.1.0 conversion: Finding→SARIF for export, SARIF→Finding for CodeQL import
- **Multi-scanner aggregator** (`aggregator.py`) — concurrent scanner execution with `asyncio.gather()`, hash-based deduplication keeping highest severity, severity-sorted output
- **CodeQL language auto-detection** — counts file extensions in target directory to pick the dominant supported language
- **CodeQL database caching** — stores database in `.sast-mcp-codeql-db/` to avoid rebuilding on every scan
- **Trivy multi-type parsing** — unified parser for three different Trivy JSON output structures (Vulnerabilities, Secrets, Misconfigurations)
- **Checkov multi-block parsing** — handles both single-dict and list-of-dicts output formats from Checkov
- **IaC language detection** — detects Terraform, Kubernetes YAML, Dockerfile, CloudFormation, Bicep, and Helm files
- **SARIF data flow support** — serializes `DataFlowStep` traces into SARIF `codeFlows` / `threadFlows`
- **SARIF fingerprint preservation** — round-trips finding hashes through SARIF `fingerprints.primaryLocationHash`
- **Comprehensive test suite** — 25+ new tests covering all three new scanners, SARIF export/parse, aggregator deduplication, and new server tools

### Changed
- Scanner factory now registers 7 scanners (was 4)
- MCP server instructions updated to describe all 7 scanners and new tools
- Updated `pyproject.toml` keywords to include trivy, codeql, checkov, sarif
- Version bumped to 0.3.0

## [0.2.0] - 2026-06-07

### Added
- **Semgrep scanner** — 4th scanner supporting 30+ languages with community rule registry
- **SSE/HTTP transport** — remote deployments via `--transport sse --port 8080`
- **API key authentication** — `SAST_MCP_API_KEY` env var for secure remote access
- **`list_scanners` tool** — check available scanners and their installation status
- **`unignore_vulnerability` tool** — reverse a previous ignore action
- **`list_ignored_vulnerabilities` tool** — view all suppressed findings
- **Typed data models** — `Finding`, `SeverityLevel`, `ConfidenceLevel` enums
- **Tree-sitter JavaScript/TypeScript support** — AST-aware context for JS/TS files
- **Configurable scan timeout** — `SAST_MCP_TIMEOUT` env var (default 300s)
- **Structured logging** — logs to stderr only (prevents stdio transport corruption)
- **Gemini CLI extension** — `gemini-extension.json` + `GEMINI.md` context file
- **Cross-platform docs** — setup guides for Claude Desktop, OpenAI, Cursor
- **Smithery.ai manifest** — marketplace listing for discovery
- **Docker support** — Dockerfile with all scanners pre-installed
- **CI/CD pipeline** — GitHub Actions for lint, test, and PyPI publish
- **Comprehensive test suite** — 30+ tests covering all scanners, enrichment, and server logic
- **Atomic ignore file writes** — prevents corruption on crash
- **Timestamps in ignore entries** — audit trail for suppressed findings
- **Backward-compatible ignore format** — migrates old `hash → reason` format

### Fixed
- **Bearer confidence hardcoded to HIGH** — now parsed from actual output
- **njsscan severity hardcoded to HIGH** — now parsed from metadata
- **njsscan only processed first file** — now handles all files in multi-file findings
- **Scanner errors silently swallowed** — stderr now propagated in error messages
- **Hash instability** — finding hashes no longer depend on line numbers
- **tree-sitter deps declared but unused** — now actually used for JS/TS context
- **Invalid severity/confidence accepted** — now validated against enum values
- **Logging to stdout corrupted stdio transport** — fixed to log to stderr only

### Changed
- Restructured to proper Python package layout (`sast_mcp_server/`)
- Updated `pyproject.toml` with full PyPI metadata, entry points, and tool configs
- Scanner factory now supports dynamic registration and metadata queries
- Replaced raw `Dict` returns with typed `Finding` dataclass

## [0.1.0] - Initial Release

### Added
- Basic MCP server with Bandit, njsscan, and Bearer scanners
- AST context enrichment for Python files
- Git diff filtering
- Finding ignore list
- Severity and confidence filtering
- Pagination support
