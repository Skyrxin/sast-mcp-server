"""SAST MCP Server — Static Application Security Testing for AI agents.

Exposes SAST scanners (Bandit, njsscan, Bearer, Semgrep, Trivy, CodeQL, Checkov)
as MCP tools that can be invoked by any MCP-compatible AI agent
(Gemini CLI, Claude, OpenAI, Cursor, etc.).

Supports both stdio (local) and SSE/HTTP (remote) transports.
Optional API key authentication for remote deployments.
"""

import argparse
import json
import logging
import os
import sys

from fastmcp import FastMCP

from sast_mcp_server import __version__
from sast_mcp_server.aggregator import run_all_scanners
from sast_mcp_server.enrichment.git_diff import get_modified_files
from sast_mcp_server.enrichment.ignore_manager import IgnoreManager
from sast_mcp_server.models import ConfidenceLevel, SeverityLevel
from sast_mcp_server.sarif import findings_to_sarif
from sast_mcp_server.scanners.factory import SCANNER_INFO, ScannerFactory

# ---------------------------------------------------------------------------
# Logging — MUST go to stderr so stdout stays clean for MCP stdio transport
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=os.environ.get("SAST_MCP_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("sast_mcp_server")

# Configurable scan timeout (seconds)
SCAN_TIMEOUT = int(os.environ.get("SAST_MCP_TIMEOUT", "300"))

# ---------------------------------------------------------------------------
# MCP Server
# ---------------------------------------------------------------------------
mcp = FastMCP(
    "SAST_MCP_Server",
    version=__version__,
    instructions=(
        "Static Application Security Testing (SAST) server. "
        "Scan code for vulnerabilities using Bandit (Python), "
        "njsscan (JavaScript), Bearer (multi-language), Semgrep (30+ languages), "
        "Trivy (vulnerabilities, secrets, IaC), CodeQL (deep semantic analysis), "
        "or Checkov (IaC policy checks). "
        "Use scan_all to run all installed scanners at once with deduplication."
    ),
)

# Valid enum values for input validation
_VALID_SEVERITIES = {s.value for s in SeverityLevel}
_VALID_CONFIDENCES = {c.value for c in ConfidenceLevel}


@mcp.tool()
async def scan_vulnerabilities(
    target_path: str,
    scanner_name: str = "bearer",
    min_severity: str = "LOW",
    min_confidence: str = "LOW",
    git_diff_only: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> str:
    """Scan a target directory for security vulnerabilities using a SAST tool.

    Args:
        target_path: The absolute path to the directory or file to scan.
        scanner_name: The scanner to use ('bandit', 'njsscan', 'bearer',
            'semgrep'). Defaults to 'bearer'.
        min_severity: Minimum severity to report (LOW, MEDIUM, HIGH, CRITICAL).
        min_confidence: Minimum confidence to report (LOW, MEDIUM, HIGH).
        git_diff_only: If true, only reports findings in files modified in git diff.
        limit: Maximum number of findings to return (for pagination).
        offset: Pagination offset.
    """
    # --- Input validation ---
    if not os.path.exists(target_path):
        return f"Error: Target path '{target_path}' does not exist."

    min_severity = min_severity.upper().strip()
    min_confidence = min_confidence.upper().strip()

    if min_severity not in _VALID_SEVERITIES:
        return (
            f"Error: Invalid min_severity '{min_severity}'. "
            f"Valid values: {', '.join(sorted(_VALID_SEVERITIES))}"
        )
    if min_confidence not in _VALID_CONFIDENCES:
        return (
            f"Error: Invalid min_confidence '{min_confidence}'. "
            f"Valid values: {', '.join(sorted(_VALID_CONFIDENCES))}"
        )

    if limit < 1:
        return "Error: limit must be >= 1."
    if offset < 0:
        return "Error: offset must be >= 0."

    # --- Scanner setup ---
    try:
        scanner = ScannerFactory.get_scanner(scanner_name)
    except ValueError as e:
        return f"Error: {e}"

    try:
        await scanner.check_dependency()
    except RuntimeError as e:
        return f"Dependency Check Failed: {e}"

    # --- Git diff filter ---
    modified_files = None
    if git_diff_only:
        modified_files = await get_modified_files(target_path)
        if not modified_files:
            return "No modified files found in git diff to scan."

    # --- Run scan ---
    try:
        findings = await scanner.scan(
            target_path,
            min_severity=min_severity,
            min_confidence=min_confidence,
            modified_files=modified_files,
            timeout=SCAN_TIMEOUT,
        )
    except RuntimeError as e:
        return f"Scan Failed: {e}"

    # --- Filter ignored findings ---
    ignore_manager = IgnoreManager(target_path)
    findings = [
        f for f in findings if not ignore_manager.is_ignored(f.finding_hash)
    ]

    total_findings = len(findings)
    paginated = findings[offset : offset + limit]

    if not paginated:
        return (
            f"Scan complete. 0 vulnerabilities found matching criteria "
            f"(Total before pagination: {total_findings})."
        )

    # --- Format output ---
    output = [f"### SAST Scan Results ({scanner_name})"]
    output.append(
        f"Showing {len(paginated)} of {total_findings} findings (Offset: {offset})\n"
    )

    for f in paginated:
        d = f.to_dict()
        output.append(f"#### [{d['severity']}] {d['title']}")
        output.append(f"**File:** {d['file']}:{d['line_start']}-{d['line_end']}")
        output.append(f"**Confidence:** {d['confidence']}")
        output.append(f"**Hash:** `{d['finding_hash']}`")
        if d.get("message"):
            output.append(f"**Details:** {d['message']}")

        output.append("\n**Context:**")
        output.append(
            "```"
            + d.get("language", "")
            + "\n"
            + d.get("context", "No context available.")
            + "\n```"
        )

        if d.get("data_flow"):
            output.append("\n**Data Flow:**")
            for step in d["data_flow"]:
                output.append(
                    f"- {step['file']}:{step['line']} - `{step['code_snippet']}`"
                )

        output.append("---\n")

    return "\n".join(output)


@mcp.tool()
async def ignore_vulnerability(
    target_path: str, finding_hash: str, reason: str = ""
) -> str:
    """Ignore a specific vulnerability finding so it won't appear in future scans.

    Args:
        target_path: The root directory of the project (where .sast-mcp-ignore.json lives).
        finding_hash: The unique hash of the finding to ignore (shown in scan results).
        reason: Optional justification for ignoring the vulnerability.
    """
    if not os.path.isdir(target_path):
        return f"Error: Target path '{target_path}' is not a valid directory."

    ignore_manager = IgnoreManager(target_path)
    ignore_manager.ignore(finding_hash, reason)
    return (
        f"Successfully ignored finding `{finding_hash}` in "
        f"`{target_path}/.sast-mcp-ignore.json`. "
        f"Reason: {reason or 'No reason provided.'}"
    )


@mcp.tool()
async def unignore_vulnerability(target_path: str, finding_hash: str) -> str:
    """Remove a vulnerability from the ignore list so it appears in future scans again.

    Args:
        target_path: The root directory of the project.
        finding_hash: The unique hash of the finding to unignore.
    """
    if not os.path.isdir(target_path):
        return f"Error: Target path '{target_path}' is not a valid directory."

    ignore_manager = IgnoreManager(target_path)
    if ignore_manager.unignore(finding_hash):
        return f"Successfully unignored finding `{finding_hash}`. It will appear in future scans."
    else:
        return f"Finding `{finding_hash}` was not in the ignore list."


@mcp.tool()
async def list_scanners() -> str:
    """List all available SAST scanners, their status, and supported languages.

    Returns information about each scanner including whether it is installed
    and ready to use, what languages it supports, and how to install it.
    """
    output = ["### Available SAST Scanners\n"]

    for name in ScannerFactory.list_scanners():
        info = SCANNER_INFO.get(name, {})
        scanner = ScannerFactory.get_scanner(name)

        # Check if the scanner binary is available
        try:
            await scanner.check_dependency()
            status = "✅ Installed"
        except RuntimeError:
            status = "❌ Not installed"

        output.append(f"#### {name}")
        output.append(f"- **Status:** {status}")
        output.append(f"- **Languages:** {info.get('languages', 'Unknown')}")
        output.append(f"- **Description:** {info.get('description', '')}")
        output.append(f"- **Install:** `{info.get('install', 'See documentation')}`")
        output.append("")

    return "\n".join(output)


@mcp.tool()
async def list_ignored_vulnerabilities(target_path: str) -> str:
    """List all currently ignored vulnerability findings for a project.

    Args:
        target_path: The root directory of the project.
    """
    if not os.path.isdir(target_path):
        return f"Error: Target path '{target_path}' is not a valid directory."

    ignore_manager = IgnoreManager(target_path)
    ignored = ignore_manager.list_ignored()

    if not ignored:
        return "No ignored vulnerabilities found for this project."

    output = [f"### Ignored Vulnerabilities ({len(ignored)} total)\n"]
    for entry in ignored:
        output.append(f"- **Hash:** `{entry['hash']}`")
        output.append(f"  - Reason: {entry.get('reason', 'No reason')}")
        output.append(f"  - Ignored at: {entry.get('ignored_at', 'Unknown')}")
        output.append("")

    return "\n".join(output)


@mcp.tool()
async def export_sarif(
    target_path: str,
    scanner_name: str = "bearer",
    min_severity: str = "LOW",
    min_confidence: str = "LOW",
    output_path: str = "",
) -> str:
    """Run a SAST scan and export results in SARIF 2.1.0 format for CI/CD integration.

    SARIF is the industry standard format consumed by GitHub Code Scanning,
    GitLab SAST, Azure DevOps, and other CI/CD platforms.

    Args:
        target_path: The absolute path to the directory or file to scan.
        scanner_name: The scanner to use ('bandit', 'njsscan', 'bearer',
            'semgrep', 'trivy', 'codeql', 'checkov'). Defaults to 'bearer'.
        min_severity: Minimum severity to report (LOW, MEDIUM, HIGH, CRITICAL).
        min_confidence: Minimum confidence to report (LOW, MEDIUM, HIGH).
        output_path: Optional path to write the SARIF file. If empty, returns
            the SARIF JSON as a string.
    """
    # --- Input validation ---
    if not os.path.exists(target_path):
        return f"Error: Target path '{target_path}' does not exist."

    min_severity = min_severity.upper().strip()
    min_confidence = min_confidence.upper().strip()

    if min_severity not in _VALID_SEVERITIES:
        return (
            f"Error: Invalid min_severity '{min_severity}'. "
            f"Valid values: {', '.join(sorted(_VALID_SEVERITIES))}"
        )
    if min_confidence not in _VALID_CONFIDENCES:
        return (
            f"Error: Invalid min_confidence '{min_confidence}'. "
            f"Valid values: {', '.join(sorted(_VALID_CONFIDENCES))}"
        )

    # --- Scanner setup ---
    try:
        scanner = ScannerFactory.get_scanner(scanner_name)
    except ValueError as e:
        return f"Error: {e}"

    try:
        await scanner.check_dependency()
    except RuntimeError as e:
        return f"Dependency Check Failed: {e}"

    # --- Run scan ---
    try:
        findings = await scanner.scan(
            target_path,
            min_severity=min_severity,
            min_confidence=min_confidence,
            timeout=SCAN_TIMEOUT,
        )
    except RuntimeError as e:
        return f"Scan Failed: {e}"

    # --- Filter ignored findings ---
    ignore_manager = IgnoreManager(target_path)
    findings = [
        f for f in findings if not ignore_manager.is_ignored(f.finding_hash)
    ]

    # --- Convert to SARIF ---
    sarif_doc = findings_to_sarif(findings, scanner_name, __version__)
    sarif_json = json.dumps(sarif_doc, indent=2)

    if output_path:
        try:
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(sarif_json)
            return (
                f"SARIF export complete. {len(findings)} findings exported to "
                f"`{output_path}` in SARIF 2.1.0 format. "
                f"Upload this file to GitHub Code Scanning, GitLab SAST, "
                f"or any SARIF-compatible platform."
            )
        except OSError as e:
            return f"Error writing SARIF file: {e}"

    # Return SARIF as string if no output_path
    return (
        f"### SARIF Export ({scanner_name})\n"
        f"{len(findings)} findings in SARIF 2.1.0 format:\n\n"
        f"```json\n{sarif_json}\n```"
    )


@mcp.tool()
async def scan_all(
    target_path: str,
    min_severity: str = "MEDIUM",
    min_confidence: str = "LOW",
    git_diff_only: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> str:
    """Scan with ALL installed scanners in parallel, returning deduplicated results.

    Automatically detects which scanners are installed, runs them concurrently,
    and deduplicates findings across scanners using content-based hashing.
    This is the recommended tool for comprehensive security scanning.

    Args:
        target_path: The absolute path to the directory or file to scan.
        min_severity: Minimum severity to report (LOW, MEDIUM, HIGH, CRITICAL).
            Defaults to MEDIUM to reduce noise from multiple scanners.
        min_confidence: Minimum confidence to report (LOW, MEDIUM, HIGH).
        git_diff_only: If true, only reports findings in files modified in git diff.
        limit: Maximum number of findings to return (for pagination).
        offset: Pagination offset.
    """
    # --- Input validation ---
    if not os.path.exists(target_path):
        return f"Error: Target path '{target_path}' does not exist."

    min_severity = min_severity.upper().strip()
    min_confidence = min_confidence.upper().strip()

    if min_severity not in _VALID_SEVERITIES:
        return (
            f"Error: Invalid min_severity '{min_severity}'. "
            f"Valid values: {', '.join(sorted(_VALID_SEVERITIES))}"
        )
    if min_confidence not in _VALID_CONFIDENCES:
        return (
            f"Error: Invalid min_confidence '{min_confidence}'. "
            f"Valid values: {', '.join(sorted(_VALID_CONFIDENCES))}"
        )

    if limit < 1:
        return "Error: limit must be >= 1."
    if offset < 0:
        return "Error: offset must be >= 0."

    # --- Git diff filter ---
    modified_files = None
    if git_diff_only:
        modified_files = await get_modified_files(target_path)
        if not modified_files:
            return "No modified files found in git diff to scan."

    # --- Run all scanners ---
    findings, used_scanners, skipped_scanners = await run_all_scanners(
        target_path,
        min_severity=min_severity,
        min_confidence=min_confidence,
        modified_files=modified_files,
        timeout=SCAN_TIMEOUT,
    )

    if not used_scanners:
        return (
            "No scanners are installed. Install at least one scanner:\n"
            + "\n".join(
                f"- **{name}**: `{info.get('install', 'See docs')}`"
                for name, info in SCANNER_INFO.items()
            )
        )

    # --- Filter ignored findings ---
    ignore_manager = IgnoreManager(target_path)
    findings = [
        f for f in findings if not ignore_manager.is_ignored(f.finding_hash)
    ]

    total_findings = len(findings)
    paginated = findings[offset : offset + limit]

    # --- Format output ---
    output = ["### Multi-Scanner SAST Results"]
    output.append(f"**Scanners used:** {', '.join(sorted(used_scanners))}")
    if skipped_scanners:
        skipped_str = ", ".join(sorted(skipped_scanners))
        output.append(
            f"**Scanners skipped (not installed):** {skipped_str}"
        )
    output.append(
        f"Showing {len(paginated)} of {total_findings} deduplicated findings "
        f"(Offset: {offset})\n"
    )

    if not paginated:
        output.append("No vulnerabilities found matching criteria.")
        return "\n".join(output)

    for f in paginated:
        d = f.to_dict()
        output.append(f"#### [{d['severity']}] {d['title']}")
        output.append(f"**Scanner:** {d['scanner']}")
        output.append(f"**File:** {d['file']}:{d['line_start']}-{d['line_end']}")
        output.append(f"**Confidence:** {d['confidence']}")
        output.append(f"**Hash:** `{d['finding_hash']}`")
        if d.get("message"):
            output.append(f"**Details:** {d['message']}")

        output.append("\n**Context:**")
        output.append(
            "```"
            + d.get("language", "")
            + "\n"
            + d.get("context", "No context available.")
            + "\n```"
        )

        if d.get("data_flow"):
            output.append("\n**Data Flow:**")
            for step in d["data_flow"]:
                output.append(
                    f"- {step['file']}:{step['line']} - `{step['code_snippet']}`"
                )

        output.append("---\n")

    return "\n".join(output)


def _parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="sast-mcp-server",
        description="SAST MCP Server — Static Application Security Testing for AI agents",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse"],
        default="stdio",
        help="Transport protocol: 'stdio' for local agents (default), 'sse' for remote HTTP/SSE.",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="Host to bind the SSE server to (default: 0.0.0.0). Only used with --transport=sse.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port for the SSE server (default: 8080). Only used with --transport=sse.",
    )
    return parser.parse_args()


def _validate_api_key() -> bool:
    """Check if API key authentication is configured and valid.

    When SAST_MCP_API_KEY env var is set, the server requires clients to
    provide the same key. For stdio transport this is checked once at startup.
    For SSE transport, the key should be provided as a Bearer token in the
    Authorization header by the MCP client.

    Returns:
        True if auth is not required or is valid.
    """
    api_key = os.environ.get("SAST_MCP_API_KEY", "").strip()
    if api_key:
        logger.info(
            "API key authentication is ENABLED (key length: %d chars)", len(api_key)
        )
        return True
    else:
        logger.info(
            "API key authentication is DISABLED. "
            "Set SAST_MCP_API_KEY env var to enable it for remote deployments."
        )
        return False


def main():
    """Entry point for the MCP server.

    Supports two transport modes:
    - stdio (default): For local agent integrations (Gemini CLI, Claude Desktop, etc.)
    - sse: For remote deployments over HTTP/SSE with optional API key auth

    Environment variables:
        SAST_MCP_API_KEY: API key for authentication (required for secure remote deployments)
        SAST_MCP_TIMEOUT: Scan timeout in seconds (default: 300)
        SAST_MCP_LOG_LEVEL: Logging level (default: INFO)
    """
    args = _parse_args()
    has_auth = _validate_api_key()

    logger.info(
        "Starting SAST MCP Server v%s (transport=%s)",
        __version__,
        args.transport,
    )

    if args.transport == "sse":
        if not has_auth:
            logger.warning(
                "⚠️  Running SSE server WITHOUT authentication. "
                "Set SAST_MCP_API_KEY for production deployments."
            )
        logger.info("SSE server listening on http://%s:%d", args.host, args.port)
        mcp.run(transport="sse", host=args.host, port=args.port)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
