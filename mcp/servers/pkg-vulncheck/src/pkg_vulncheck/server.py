import asyncio

from httpx import AsyncClient
from mcp.server import MCPServer

from pkg_vulncheck.models import PackageResult, ScanResult
from pkg_vulncheck.pkg_tools import get_package_result, load_file

mcp = MCPServer("pkg-vulncheck")

MAX_CONCURRENT_SCANS: int = 10
TIMEOUT: float = 30.0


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
    async with AsyncClient(timeout=TIMEOUT) as client:
        return await get_package_result(
            client=client,
            ecosystem=ecosystem,
            name=name,
            version=version,
        )


@mcp.tool()
async def scan_manifest(file_path: str) -> ScanResult:
    """Scans every package in a dependency manifest file for known vulnerabilities.

    Args:
        file_path: Path to the manifest file. Supported files are Pipfile.lock, uv.lock,
        requirements.txt, and package-lock.json.

    Returns:
        The scan result: source (the file_path as given), total_checked (the number of
        packages read from the file), and packages (only the packages with at least one
        known vulnerability). Each package has package, ecosystem, version, count, and a
        list of vulnerabilities with vuln id, summary, aliases, severity, and fixed version.
    """
    ecosystem, all_packages = load_file(file_path)
    sem = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
    async with AsyncClient(timeout=TIMEOUT) as client:
        results = await asyncio.gather(
            *[
                get_package_result(
                    client=client,
                    ecosystem=ecosystem,
                    name=package.name,
                    version=package.version,
                    sem=sem,
                )
                for package in all_packages
            ]
        )
    return ScanResult(
        packages=[result for result in results if result.count > 0],
        source=file_path,
        total_checked=len(all_packages),
    )


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    # import asyncio
    # print(asyncio.run(check_package("PyPI", "httpx", "0.19.0")))
    main()
