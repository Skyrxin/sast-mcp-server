"""CycloneDX export for SAST MCP Server.

Produces a CycloneDX 1.5 document carrying the discovered ``vulnerabilities``
(a Vulnerability Disclosure Report / VEX-style BOM). When findings come from
SCA scanners the affected packages are also emitted as ``components`` so the
document doubles as a lightweight dependency SBOM.
"""

import re
from datetime import datetime, timezone

from sast_mcp_server.models import Finding, SeverityLevel

CYCLONEDX_SPEC_VERSION = "1.5"

# Our severity → CycloneDX rating severity vocabulary.
_CDX_SEVERITY = {
    SeverityLevel.CRITICAL: "critical",
    SeverityLevel.HIGH: "high",
    SeverityLevel.MEDIUM: "medium",
    SeverityLevel.LOW: "low",
}

# Scanners whose findings represent dependency vulnerabilities (SCA).
_SCA_SCANNERS = {"osv-scanner", "trivy"}

_PACKAGE_RE = re.compile(r"Package:\s*([^\s@]+)@([^\s\)]+)")


def _parse_package(finding: Finding) -> tuple[str, str] | None:
    """Best-effort extraction of (name, version) from an SCA finding's context."""
    match = _PACKAGE_RE.search(finding.context or "")
    if match:
        return match.group(1), match.group(2)
    return None


def _cwe_ints(cwe: str) -> list[int]:
    """Extract integer CWE ids from a free-form CWE string."""
    return [int(n) for n in re.findall(r"(\d+)", cwe or "")]


def _vuln_id(finding: Finding) -> str:
    """Derive the vulnerability identifier (the CVE/GHSA id when present)."""
    token = finding.title.split()[0] if finding.title else ""
    if token and (token.upper().startswith(("CVE-", "GHSA-")) or token[0].isalpha()):
        return token
    return finding.title or finding.finding_hash[:12]


def findings_to_cyclonedx(
    findings: list[Finding],
    version: str = "0.7.0",
    sca_only: bool = True,
) -> dict:
    """Convert findings into a CycloneDX 1.5 BOM dict.

    Args:
        findings: Findings to include.
        version: Tool version recorded in metadata.
        sca_only: If True (default), include only dependency (SCA) findings —
            the natural scope of an SBOM/VDR. If False, include every finding.

    Returns:
        A CycloneDX 1.5 document as a dict.
    """
    selected = [
        f for f in findings if (not sca_only or f.scanner in _SCA_SCANNERS)
    ]

    components: dict[str, dict] = {}
    vulnerabilities: list[dict] = []

    for finding in selected:
        bom_ref: str | None = None
        pkg = _parse_package(finding)
        if pkg:
            name, ver = pkg
            purl = f"pkg:generic/{name}@{ver}"
            bom_ref = purl
            components.setdefault(
                purl,
                {
                    "type": "library",
                    "name": name,
                    "version": ver,
                    "purl": purl,
                    "bom-ref": purl,
                },
            )

        rating: dict = {"severity": _CDX_SEVERITY.get(finding.severity, "unknown")}
        if finding.cvss_score is not None:
            rating["score"] = finding.cvss_score
        if finding.cvss_vector:
            rating["vector"] = finding.cvss_vector
            rating["method"] = "CVSSv3"

        vuln: dict = {
            "id": _vuln_id(finding),
            "source": {"name": finding.scanner},
            "ratings": [rating],
        }
        cwes = _cwe_ints(finding.cwe)
        if cwes:
            vuln["cwes"] = cwes
        if finding.message:
            vuln["description"] = finding.message
        if finding.remediation:
            vuln["recommendation"] = finding.remediation
        if finding.references:
            vuln["advisories"] = [{"url": url} for url in finding.references]
        if bom_ref:
            vuln["affects"] = [{"ref": bom_ref}]
        vulnerabilities.append(vuln)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {"vendor": "sast-mcp-server", "name": "sast-mcp-server", "version": version}
            ],
        },
        "components": list(components.values()),
        "vulnerabilities": vulnerabilities,
    }
