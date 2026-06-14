"""Reporting outputs for SAST MCP Server (CycloneDX SBOM/VDR, HTML report)."""

from sast_mcp_server.reporting.html import findings_to_html
from sast_mcp_server.reporting.sbom import findings_to_cyclonedx

__all__ = ["findings_to_cyclonedx", "findings_to_html"]
