from httpx import AsyncClient

from pkg_vulncheck.models import PackageResult, VulnResult

OSV_URL: str = "https://api.osv.dev/v1/query"


async def get_package_result(
    client: AsyncClient, ecosystem: str, name: str, version: str
) -> PackageResult:
    """Queries the OSV.dev API for known vulnerabilities in a specific package version.

    The caller owns ``client``: it is used here but not closed.

    Args:
        client: httpx AsyncClient used to request OSV.dev for package info.
        ecosystem: Case-sensitive package ecosystem name (e.g., "PyPI", "npm", "Go").
        name: Exact name of the package within the specified ecosystem.
        version: Specific resolved version string (e.g., "2.4.1"), not a version range.

    Returns:
        A PackageResult object containing package name, ecosystem, version, along with
        count of vulnerabilities and a list of VulnResult containing vuln id, summary,
        aliases, severity, and fixed version.

    Raises:
        httpx.HTTPStatusError: If the OSV.dev API returns a 4xx or 5xx status code.
        httpx.RequestError: If a network error or timeout occurs during the request.
    """
    payload = {
        "version": version,
        "package": {
            "name": name,
            "ecosystem": ecosystem,
        },
    }

    response = await client.post(OSV_URL, json=payload)
    response.raise_for_status()

    vuln_results = [
        VulnResult.model_validate(vuln, context={"name": name, "ecosystem": ecosystem})
        for vuln in response.json().get("vulns", [])
    ]
    return PackageResult(
        package=name,
        ecosystem=ecosystem,
        version=version,
        count=len(vuln_results),
        vulnerabilities=vuln_results,
    )
