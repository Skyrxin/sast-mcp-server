## Tool Purpose

This extension provides **SAST (Static Application Security Testing)** scanning capabilities.
It can scan codebases for security vulnerabilities using industry-standard tools:
Bandit (Python), njsscan (JavaScript/Node.js), Bearer (multi-language with data-flow analysis),
Semgrep (30+ languages with community rule registry), Trivy (vulnerabilities, secrets, IaC),
CodeQL (deep semantic analysis with taint tracking), and Checkov (Infrastructure-as-Code policies).

## Available Tools

1. **`scan_vulnerabilities`** — Scan a directory for security vulnerabilities
2. **`scan_all`** — Run ALL installed scanners in parallel with deduplication
3. **`export_sarif`** — Export scan results in SARIF 2.1.0 format for CI/CD
4. **`list_scanners`** — Check which scanners are installed and available
5. **`ignore_vulnerability`** — Suppress a known false positive
6. **`unignore_vulnerability`** — Re-enable a previously ignored finding
7. **`list_ignored_vulnerabilities`** — Show all currently suppressed findings

## Usage Patterns

### Initial Setup
Always start by calling `list_scanners` to verify which tools are available on the user's system.

### Choosing a Scanner
- **Python projects** → use `scanner_name="bandit"` or `scanner_name="semgrep"`
- **JavaScript/Node.js projects** → use `scanner_name="njsscan"` or `scanner_name="semgrep"`
- **Multi-language or uncertain** → use `scanner_name="semgrep"` (broadest coverage)
- **Data-flow analysis needed** → use `scanner_name="bearer"`
- **Dependency CVEs / secrets / IaC** → use `scanner_name="trivy"`
- **Deep semantic analysis** → use `scanner_name="codeql"` (slower but finds complex flaws)
- **Infrastructure-as-Code policies** → use `scanner_name="checkov"`
- **Comprehensive scan** → use `scan_all` to run everything installed at once

### Scanning Workflow
1. Call `scan_vulnerabilities` (or `scan_all` for comprehensive coverage) with the project root path
2. Review findings — focus on HIGH and CRITICAL severity first
3. For each finding, suggest a fix based on the provided code context
4. If the user confirms a false positive, use `ignore_vulnerability` with a clear reason

### CI/CD Integration
Use `export_sarif` to generate SARIF 2.1.0 output that can be uploaded to:
- GitHub Code Scanning
- GitLab SAST
- Azure DevOps
- Any SARIF-compatible security dashboard

### Incremental Scanning
When reviewing a pull request or recent changes, use `git_diff_only=True` to only scan modified files.

### Pagination
For large codebases, use `min_severity="HIGH"` to focus on critical issues first,
or use `limit` and `offset` for pagination.

## Best Practices
- Always explain findings in plain language, not just technical jargon
- Provide concrete code fix suggestions alongside each finding
- Group related findings together when presenting results
- Use `min_severity="MEDIUM"` as a sensible default for most scans
- When a scan returns many results, summarize the top issues before showing details
- Use `scan_all` for the most comprehensive security assessment
- Use `export_sarif` when the user wants CI/CD integration or a shareable report
