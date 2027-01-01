import asyncio
import json
import tomllib
from collections.abc import Callable
from contextlib import nullcontext
from enum import StrEnum
from pathlib import Path
from typing import Any

from httpx import AsyncClient

from pkg_vulncheck.models import LockedPackage, PackageResult, VulnResult

OSV_URL: str = "https://api.osv.dev/v1/query"


class DependencyFile(StrEnum):
    PACKAGE_LOCK_JSON = "package-lock.json"
    PIPFILE_LOCK = "Pipfile.lock"
    UV_LOCK = "uv.lock"
    REQUIREMENTS_TXT = "requirements.txt"

    @property
    def ecosystem(self) -> str:
        if self is DependencyFile.PACKAGE_LOCK_JSON:
            return "npm"
        return "PyPI"


def _parse_package_lock_json(content: str) -> list[LockedPackage]:
    """Reads every installed npm package version from a package-lock.json file.

    Nested copies are included. When two packages depend on different versions of the same
    package, npm installs both, and each copy is returned. Workspace links and the root project
    are skipped because they have no "node_modules/" path or no version.

    Args:
        content: Text of a package-lock.json file (lockfile v1, v2 or v3).

    Returns:
        A list of LockedPackage(name, version). Scoped names keep their "@scope/" prefix. The
        same name can appear more than once, once for each installed version.
    """
    data = json.loads(content)
    if "packages" not in data:
        return _walk_v1_dependencies(data.get("dependencies", {}))
    return [
        LockedPackage(name=location.rsplit("node_modules/", 1)[1], version=info["version"])
        for location, info in data["packages"].items()
        if "node_modules/" in location and "version" in info
    ]


def _walk_v1_dependencies(dependencies: dict[str, Any]) -> list[LockedPackage]:
    """Collects versions from a lockfile v1 "dependencies" tree, including nested entries.

    Args:
        dependencies: The "dependencies" mapping at one level of the v1 tree.

    Returns:
        A list of LockedPackage for every entry at this level and below it.
    """
    found: list[LockedPackage] = []
    for name, info in dependencies.items():
        if "version" in info:
            found.append(LockedPackage(name=name, version=info["version"]))
        found.extend(_walk_v1_dependencies(info.get("dependencies", {})))
    return found


def _parse_pipfile_lock(content: str) -> list[LockedPackage]:
    """Reads the pinned versions from a Pipfile.lock file.

    Both the "default" and "develop" sections are read. The leading "==" is removed from each
    version. Entries with no version, such as git or editable requirements, are skipped because
    they do not name a version to check.

    Args:
        content: Text of a Pipfile.lock file.

    Returns:
        A list of LockedPackage(name, version) for each entry that has a version.
    """
    data = json.loads(content)
    return [
        LockedPackage(name=name, version=info["version"].lstrip("="))
        for section in ("default", "develop")
        for name, info in data.get(section, {}).items()
        if "version" in info
    ]


def _is_project_itself(pkg: dict[str, Any]) -> bool:
    """Tells whether a uv.lock entry is the project being locked, not a dependency.

    Args:
        pkg: One [[package]] table from uv.lock.

    Returns:
        True if the entry's source is "editable" or "virtual", which is how uv records the
        project itself.
    """
    source = pkg.get("source", {})
    return "editable" in source or "virtual" in source


def _parse_uv_lock(content: str) -> list[LockedPackage]:
    """Reads the locked package versions from a uv.lock file, skipping the project itself.

    uv can write several [[package]] entries for one name when a package needs different
    versions on different Pythons or platforms. All of them are returned. The project's own
    entry (source "editable" or "virtual") is left out.

    Args:
        content: Text of a uv.lock file.

    Returns:
        A list of LockedPackage(name, version), one per [[package]] entry that has a version.
    """
    data = tomllib.loads(content)
    return [
        LockedPackage(name=pkg["name"], version=pkg["version"])
        for pkg in data.get("package", [])
        if "version" in pkg and not _is_project_itself(pkg)
    ]


def _parse_requirements_txt(content: str) -> list[LockedPackage]:
    """Reads the pinned (==) requirements from a requirements.txt file.

    Inline comments, environment markers and extras are removed. Hash options after the version
    (pip-compile's "--hash=..." lines and the trailing "\\" that continues a line) are dropped, so
    only the version itself is kept. Lines without "==" are ignored, since they do not give an
    exact version.

    Args:
        content: Text of a requirements.txt file.

    Returns:
        A list of LockedPackage(name, version) for each pinned requirement.
    """
    packages: list[LockedPackage] = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if "==" not in line:
            continue
        name, version = line.split("==", 1)
        version_parts = version.split()
        if version_parts:
            packages.append(
                LockedPackage(name=name.split("[", 1)[0].strip(), version=version_parts[0])
            )
    return packages


def load_file(file_path: str | Path) -> tuple[str, list[LockedPackage]]:
    """Reads a supported dependency file and returns its ecosystem and packages.

    The file type is chosen from the file name, so it must be one of package-lock.json,
    Pipfile.lock, uv.lock or requirements.txt.

    Args:
        file_path: Path to the dependency file.

    Returns:
        A tuple of (ecosystem, packages). The ecosystem is "npm" for package-lock.json and
        "PyPI" for the others. packages is a list of LockedPackage(name, version).

    Raises:
        ValueError: If the file name is not a supported dependency file.
    """
    path = Path(file_path)

    try:
        file_type = DependencyFile(path.name)
    except ValueError:
        raise ValueError(f"Unsupported dependency file: {path.name}") from None

    content = path.read_text(encoding="utf-8")

    parsers: dict[DependencyFile, Callable[[str], list[LockedPackage]]] = {
        DependencyFile.PACKAGE_LOCK_JSON: _parse_package_lock_json,
        DependencyFile.PIPFILE_LOCK: _parse_pipfile_lock,
        DependencyFile.UV_LOCK: _parse_uv_lock,
        DependencyFile.REQUIREMENTS_TXT: _parse_requirements_txt,
    }
    return file_type.ecosystem, parsers[file_type](content)


async def get_package_result(
    client: AsyncClient,
    ecosystem: str,
    name: str,
    version: str,
    sem: asyncio.Semaphore | None = None,
) -> PackageResult:
    """Queries the OSV.dev API for known vulnerabilities in a specific package version.

    The caller owns ``client``: it is used here but not closed.

    Args:
        client: httpx AsyncClient used to request OSV.dev for package info.
        ecosystem: Case-sensitive package ecosystem name (e.g., "PyPI", "npm", "Go").
        name: Exact name of the package within the specified ecosystem.
        version: Specific resolved version string (e.g., "2.4.1"), not a version range.
        sem: Optional semaphore shared across concurrent calls to cap how many
        OSV requests run at once. If None, the request runs without a limit.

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
    async with sem if sem is not None else nullcontext():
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
