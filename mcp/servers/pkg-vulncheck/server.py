import asyncio
from typing import List, Dict

from httpx import AsyncClient
from mcp.server import MCPServer

mcp = MCPServer("pkg-vulncheck")
osdev_url: str = "https://api.osv.dev/v1/query"

@mcp.tool()
async def check_package(ecosystem:str, name:str, version: str) -> List[Dict]:
    """Queries the OSV.dev API for known vulnerabilities in a specific package version.

    Args:
        ecosystem: Case-sensitive package ecosystem name (e.g., "PyPI", "npm", "Go").
        name: Exact name of the package within the specified ecosystem.
        version: Specific resolved version string (e.g., "2.4.1"), not a version range.

    Returns:
        A list of vulnerability dictionaries returned by OSV.dev. Returns an empty
        list if no known vulnerabilities are found.

    Raises:
        httpx.HTTPStatusError: If the OSV.dev API returns a 4xx or 5xx status code.
        httpx.RequestError: If a network error or timeout occurs during the request.
    """
    payload = {
        "version": version,
        "package":{
            "name": name,
            "ecosystem": ecosystem,
        },
    }

    async with AsyncClient(timeout=30.0) as client:
        response = await client.post(osdev_url, json=payload)
        response.raise_for_status()
    return response.json().get("vulns", [])


if __name__ == "__main__":
    # result = asyncio.run(check_package("PyPI", "httpx", "0.19.0"))
    # print(result)
    mcp.run()
