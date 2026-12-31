from httpx import AsyncClient
from mcp.server import MCPServer

from pkg_vulncheck.models import PackageResult
from pkg_vulncheck.pkg_tools import get_package_result

mcp = MCPServer("pkg-vulncheck")


@mcp.tool()
async def check_package(ecosystem: str, name: str, version: str) -> PackageResult:
    """Queries the OSV.dev API for known vulnerabilities in a specific package version.

    Args:
        ecosystem: Case-sensitive package ecosystem name (e.g., "PyPI", "npm", "Go").
        name: Exact name of the package within the specified ecosystem.
        version: Specific resolved version string (e.g., "2.4.1"), not a version range.

    Returns:
        A PackageResult object containing package name, ecosystem, version, along with
        count of vulnerabilities and a list of VulnResult containing vuln id, summary,
        aliases, severity, and fixed version.
    """
    async with AsyncClient(timeout=30.0) as client:
        return await get_package_result(
            client=client,
            ecosystem=ecosystem,
            name=name,
            version=version,
        )


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    # import asyncio
    # print(asyncio.run(check_package("PyPI", "httpx", "0.19.0")))
    main()
