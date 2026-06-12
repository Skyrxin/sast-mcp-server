"""GitHub Code Scanning integration — upload SARIF to a repository.

Posts a SARIF report to GitHub's
``POST /repos/{owner}/{repo}/code-scanning/sarifs`` REST endpoint. The API
requires the SARIF payload to be gzip-compressed and base64-encoded.

Configuration is read from the environment:

- ``GITHUB_TOKEN``: A token with ``security_events: write`` scope
  (used as ``Authorization: Bearer ...``).
"""

import base64
import gzip
import logging
import os

import httpx

from sast_mcp_server.integrations import IntegrationError

logger = logging.getLogger(__name__)

GITHUB_TOKEN_ENV = "GITHUB_TOKEN"
GITHUB_API_BASE = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
DEFAULT_TIMEOUT = 60.0


async def upload_to_github(
    sarif_path: str,
    repo: str,
    commit_sha: str,
    ref: str,
    api_base: str = GITHUB_API_BASE,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict:
    """Upload a SARIF report to GitHub Code Scanning.

    Args:
        sarif_path: Path to a SARIF file produced by ``export_sarif``.
        repo: Repository in ``owner/name`` form.
        commit_sha: The full SHA of the commit the results apply to.
        ref: The fully qualified ref (e.g. ``refs/heads/main``).
        api_base: GitHub API base URL (override for GitHub Enterprise).
        timeout: HTTP timeout in seconds.

    Returns:
        The parsed JSON response from GitHub (contains the analysis ``id``
        and a ``url`` to poll processing status).

    Raises:
        IntegrationError: If the token is missing, ``repo`` is malformed, the
            file is unreadable, or GitHub returns a non-success status.
    """
    token = os.environ.get(GITHUB_TOKEN_ENV, "").strip()
    if not token:
        raise IntegrationError(
            f"GitHub is not configured. Set the {GITHUB_TOKEN_ENV} "
            "environment variable (needs security_events: write scope)."
        )

    if "/" not in repo or repo.count("/") != 1:
        raise IntegrationError(
            f"Invalid repo '{repo}'. Expected 'owner/name' format."
        )

    try:
        with open(sarif_path, "rb") as f:
            sarif_bytes = f.read()
    except OSError as err:
        raise IntegrationError(f"Could not read SARIF file '{sarif_path}': {err}") from err

    encoded = base64.b64encode(gzip.compress(sarif_bytes)).decode("ascii")
    endpoint = f"{api_base.rstrip('/')}/repos/{repo}/code-scanning/sarifs"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
    }
    body = {"commit_sha": commit_sha, "ref": ref, "sarif": encoded}

    logger.info("Uploading SARIF to GitHub Code Scanning for %s", repo)
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(endpoint, headers=headers, json=body)
    except httpx.HTTPError as err:
        raise IntegrationError(f"GitHub request failed: {err}") from err

    if resp.status_code >= 400:
        raise IntegrationError(
            f"GitHub returned {resp.status_code}: {resp.text[:500]}"
        )

    try:
        data = resp.json()
    except ValueError:
        return {"status_code": resp.status_code, "text": resp.text}
    return data if isinstance(data, dict) else {"response": data}
