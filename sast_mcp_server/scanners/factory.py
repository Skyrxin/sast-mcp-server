"""Scanner factory — maps scanner names to their implementations."""

import logging

from sast_mcp_server.scanners.bandit import BanditScanner
from sast_mcp_server.scanners.base import BaseScanner
from sast_mcp_server.scanners.bearer import BearerScanner
from sast_mcp_server.scanners.checkov import CheckovScanner
from sast_mcp_server.scanners.codeql import CodeQLScanner
from sast_mcp_server.scanners.njsscan import NjsscanScanner
from sast_mcp_server.scanners.semgrep import SemgrepScanner
from sast_mcp_server.scanners.trivy import TrivyScanner

logger = logging.getLogger(__name__)

# Registry of all available scanners
_SCANNER_REGISTRY: dict[str, type[BaseScanner]] = {
    "bandit": BanditScanner,
    "njsscan": NjsscanScanner,
    "bearer": BearerScanner,
    "semgrep": SemgrepScanner,
    "trivy": TrivyScanner,
    "codeql": CodeQLScanner,
    "checkov": CheckovScanner,
}

# Metadata for the list_scanners tool
SCANNER_INFO: dict[str, dict[str, str]] = {
    "bandit": {
        "description": "Python security linter (finds common security issues in Python code)",
        "languages": "Python",
        "install": "pip install bandit",
    },
    "njsscan": {
        "description": "Node.js/JavaScript static security analysis tool",
        "languages": "JavaScript, TypeScript, Node.js",
        "install": "pip install njsscan",
    },
    "bearer": {
        "description": "Multi-language SAST with data-flow analysis",
        "languages": "Python, JavaScript, TypeScript, Ruby, Java, Go, PHP",
        "install": "https://docs.bearer.com/installation/",
    },
    "semgrep": {
        "description": "Multi-language SAST with community rule registry (30+ languages)",
        "languages": (
            "Python, JavaScript, TypeScript, Java, Go, Ruby, C, C++, C#, "
            "Rust, Kotlin, Swift, PHP, Scala, and more"
        ),
        "install": "pip install semgrep",
    },
    "trivy": {
        "description": "All-in-one scanner for vulnerabilities, secrets, and IaC misconfigurations",
        "languages": "All (dependency CVEs), IaC (Terraform, K8s, Docker, CloudFormation)",
        "install": "https://aquasecurity.github.io/trivy/latest/getting-started/installation/",
    },
    "codeql": {
        "description": "Deep semantic SAST with data-flow and taint tracking (by GitHub)",
        "languages": "Python, JavaScript, TypeScript, Java, C/C++, C#, Go, Ruby, Swift",
        "install": "https://github.com/github/codeql-cli-binaries/releases",
    },
    "checkov": {
        "description": "Infrastructure-as-Code policy scanner with 1000+ built-in checks",
        "languages": "Terraform, Kubernetes, Docker, CloudFormation, Azure ARM, Helm",
        "install": "pip install checkov",
    },
}


class ScannerFactory:
    """Factory for creating scanner instances."""

    @staticmethod
    def get_scanner(name: str) -> BaseScanner:
        """Create and return a scanner instance by name.

        Args:
            name: Scanner name (case-insensitive). One of: bandit, njsscan, bearer.

        Returns:
            An instance of the requested scanner.

        Raises:
            ValueError: If the scanner name is not recognized.
        """
        name_lower = name.lower().strip()
        if name_lower not in _SCANNER_REGISTRY:
            supported = ", ".join(sorted(_SCANNER_REGISTRY.keys()))
            raise ValueError(
                f"Scanner '{name}' is not supported. "
                f"Supported scanners: {supported}"
            )
        return _SCANNER_REGISTRY[name_lower]()

    @staticmethod
    def list_scanners() -> list[str]:
        """Return list of all registered scanner names."""
        return sorted(_SCANNER_REGISTRY.keys())
