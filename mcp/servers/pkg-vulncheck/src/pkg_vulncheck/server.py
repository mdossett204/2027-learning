# import asyncio
from typing import Any

from httpx import AsyncClient
from mcp.server import MCPServer
from pydantic import BaseModel, Field, ValidationInfo, model_validator

mcp = MCPServer("pkg-vulncheck")
OSDEV_URL: str = "https://api.osv.dev/v1/query"


class VulnResult(BaseModel):
    vuln_id: str | None = Field(default=None, description="vulnerability id")
    vuln_summary: str | None = Field(default=None, description="the summary of the vulnerability")
    aliases: list[str] = Field(
        default_factory=list, description="A list of vulnerability id that are aliases"
    )
    severity: str | None = Field(default=None, description="severity of the vulnerability")
    fixed_version: str | None = Field(default=None, description="the version it is fixed.")

    @model_validator(mode="before")
    @classmethod
    def preprocess_result(cls, vuln: dict[str, Any], info: ValidationInfo) -> Any:
        if not isinstance(vuln, dict) or "id" not in vuln:
            return vuln

        context = info.context or {}
        name = context.get("name")
        ecosystem = context.get("ecosystem")

        vuln_id = vuln.get("id")
        vuln_summary = vuln.get("summary")
        aliases = vuln.get("aliases", [])
        severity = vuln.get("database_specific", {}).get("severity")
        fixed = next(
            (
                event["fixed"]
                for package in vuln.get("affected", [])
                if (package.get("package", {})).get("name") == name
                and (package.get("package", {})).get("ecosystem") == ecosystem
                for pkg_range in package.get("ranges", [])
                for event in pkg_range.get("events", [])
                if "fixed" in event
            ),
            None,
        )
        return {
            "vuln_id": vuln_id,
            "vuln_summary": vuln_summary,
            "aliases": aliases,
            "severity": severity,
            "fixed_version": fixed,
        }


class PackageResult(BaseModel):
    package: str = Field(description="The name of the software package.")
    ecosystem: str = Field(description="The ecosystem where you can download the package from.")
    version: str = Field(description="The version for this package.")
    count: int = Field(
        ge=0,
        description=(
            "The number of vulnerabilities associated with this package version and ecosystem."
        ),
    )
    vulnerabilities: list[VulnResult] = Field(
        default_factory=list, description="A list of each vulnerability."
    )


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

    async with AsyncClient(timeout=30.0) as client:
        response = await client.post(OSDEV_URL, json=payload)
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


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    # result = asyncio.run(check_package("PyPI", "httpx", "0.19.0"))
    # print(result)
    main()
