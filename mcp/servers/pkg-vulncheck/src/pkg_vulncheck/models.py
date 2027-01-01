import re
from typing import Any

from pydantic import BaseModel, Field, ValidationInfo, model_validator


def _normalize_pkg_name(pkg_name: str) -> str:
    """
    normalize software package name so that way
    when you see many numbers of -_. it is converted to -
    and lower case see examples below:

    PyYAML → pyyaml
    Jinja2 → jinja2
    typing_extensions → typing-extensions
    Typing_Extensions → typing-extensions
    typing.extensions → typing-extensions
    typing--extensions → typing-extensions
    zope.interface → zope-interface
    ruamel.yaml → ruamel-yaml
    foo_.bar → foo-bar
    httpx → httpx (already normal, so nothing changes)

    Args:
    pkg_name: name of the package.

    Returns:
    the normalized version of the pkg_name.
    """
    return re.sub(r"[-_.]+", "-", pkg_name).lower()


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
        name: str = context.get("name", "")
        ecosystem: str = context.get("ecosystem", "")

        vuln_id = vuln.get("id")
        vuln_summary = vuln.get("summary")
        aliases = vuln.get("aliases", [])
        severity = vuln.get("database_specific", {}).get("severity")
        fixed = next(
            (
                event["fixed"]
                for package in vuln.get("affected", [])
                if (pkg := package.get("package", {})).get("ecosystem", "").lower()
                == ecosystem.lower()
                and _normalize_pkg_name(pkg.get("name", "")) == _normalize_pkg_name(name)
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


class LockedPackage(BaseModel):
    """One package version pinned by a dependency file."""

    name: str = Field(description="Package name as written in the dependency file.")
    version: str = Field(description="Exact version string from the dependency file.")


class ScanResult(BaseModel):
    """The manifest scan results after going over manifest files such as uv.lock."""

    packages: list[PackageResult] = Field(
        default_factory=list,
        description="Packages that have at least one known vulnerability.",
    )
    source: str = Field(description="The manifest file path that was scanned.")
    total_checked: int = Field(ge=0, description="The total number of packages scanned.")
