"""Tests for pkg_vulncheck.server.

The OSV.dev API is mocked with httpx.MockTransport, so these tests never touch the network.
"""

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from pkg_vulncheck import server
from pkg_vulncheck.models import PackageResult, ScanResult, VulnResult, _normalize_pkg_name
from pkg_vulncheck.pkg_tools import OSV_URL, get_package_result

OSV_VULN_FIXED = {
    "id": "GHSA-aaaa-bbbb-cccc",
    "summary": "Request smuggling in httpx",
    "aliases": ["CVE-2026-0001"],
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"name": "httpx", "ecosystem": "PyPI"},
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "0.23.0"}],
                }
            ],
        }
    ],
}

OSV_VULN_NO_FIX = {
    "id": "GHSA-dddd-eeee-ffff",
    "summary": "Unfixed issue",
    "aliases": [],
    "database_specific": {"severity": "LOW"},
    "affected": [
        {
            "package": {"name": "httpx", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
        }
    ],
}


def _context(name: str = "httpx", ecosystem: str = "PyPI") -> dict[str, str]:
    return {"name": name, "ecosystem": ecosystem}


def _use_mock_osv(
    monkeypatch: pytest.MonkeyPatch,
    handler: Callable[[httpx.Request], httpx.Response],
) -> list[httpx.Request]:
    """Route the server's AsyncClient through a MockTransport and record requests."""
    seen: list[httpx.Request] = []

    def recording_handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    transport = httpx.MockTransport(recording_handler)

    def factory(**kwargs: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=transport, **kwargs)

    monkeypatch.setattr(server, "AsyncClient", factory)
    return seen


# --- VulnResult preprocessing -------------------------------------------------


def test_vuln_result_flattens_osv_entry() -> None:
    result = VulnResult.model_validate(OSV_VULN_FIXED, context=_context())

    assert result.vuln_id == "GHSA-aaaa-bbbb-cccc"
    assert result.vuln_summary == "Request smuggling in httpx"
    assert result.aliases == ["CVE-2026-0001"]
    assert result.severity == "HIGH"
    assert result.fixed_version == "0.23.0"


def test_fixed_version_is_none_when_no_fixed_event() -> None:
    result = VulnResult.model_validate(OSV_VULN_NO_FIX, context=_context())

    assert result.fixed_version is None
    assert result.severity == "LOW"


def test_fixed_version_ignores_other_packages() -> None:
    result = VulnResult.model_validate(OSV_VULN_FIXED, context=_context("requests", "PyPI"))

    assert result.fixed_version is None


def test_fixed_version_ignores_other_ecosystems() -> None:
    result = VulnResult.model_validate(OSV_VULN_FIXED, context=_context("httpx", "npm"))

    assert result.fixed_version is None


OSV_VULN_PYPI_NORMALIZED = {
    "id": "GHSA-typing-ext",
    "summary": "Name stored with hyphens",
    "affected": [
        {
            "package": {"name": "typing-extensions", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.12.0"}]}],
        }
    ],
}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("PyYAML", "pyyaml"),
        ("Jinja2", "jinja2"),
        ("typing_extensions", "typing-extensions"),
        ("Typing_Extensions", "typing-extensions"),
        ("typing.extensions", "typing-extensions"),
        ("typing--extensions", "typing-extensions"),
        ("zope.interface", "zope-interface"),
        ("ruamel.yaml", "ruamel-yaml"),
        ("foo_.bar", "foo-bar"),
        ("httpx", "httpx"),
    ],
)
def test_normalize_pkg_name(raw: str, expected: str) -> None:
    assert _normalize_pkg_name(raw) == expected


@pytest.mark.parametrize("query", ["typing-extensions", "typing_extensions", "Typing.Extensions"])
def test_fixed_version_matches_normalized_name(query: str) -> None:
    result = VulnResult.model_validate(OSV_VULN_PYPI_NORMALIZED, context=_context(query, "PyPI"))

    assert result.fixed_version == "4.12.0"


def test_fixed_version_matches_ecosystem_case_insensitively() -> None:
    result = VulnResult.model_validate(OSV_VULN_FIXED, context=_context("httpx", "pypi"))

    assert result.fixed_version == "0.23.0"


def test_missing_optional_fields_default_to_none_or_empty() -> None:
    bare = {"id": "OSV-1"}

    result = VulnResult.model_validate(bare, context=_context())

    assert result.vuln_id == "OSV-1"
    assert result.vuln_summary is None
    assert result.aliases == []
    assert result.severity is None
    assert result.fixed_version is None


# --- check_package ------------------------------------------------------------


def test_check_package_no_known_vulnerabilities(monkeypatch: pytest.MonkeyPatch) -> None:
    _use_mock_osv(monkeypatch, lambda request: httpx.Response(200, json={}))

    result = asyncio.run(server.check_package("PyPI", "httpx", "0.28.1"))

    assert isinstance(result, PackageResult)
    assert result.count == 0
    assert result.vulnerabilities == []
    assert result.package == "httpx"
    assert result.ecosystem == "PyPI"
    assert result.version == "0.28.1"


def test_check_package_returns_vulnerabilities(monkeypatch: pytest.MonkeyPatch) -> None:
    body = {"vulns": [OSV_VULN_FIXED, OSV_VULN_NO_FIX]}
    _use_mock_osv(monkeypatch, lambda request: httpx.Response(200, json=body))

    result = asyncio.run(server.check_package("PyPI", "httpx", "0.19.0"))

    assert result.count == 2
    assert [v.vuln_id for v in result.vulnerabilities] == [
        "GHSA-aaaa-bbbb-cccc",
        "GHSA-dddd-eeee-ffff",
    ]
    assert result.vulnerabilities[0].fixed_version == "0.23.0"
    assert result.vulnerabilities[1].fixed_version is None


def test_check_package_sends_expected_query(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _use_mock_osv(monkeypatch, lambda request: httpx.Response(200, json={}))

    asyncio.run(server.check_package("npm", "left-pad", "1.3.0"))

    assert len(seen) == 1
    request = seen[0]
    assert request.method == "POST"
    assert str(request.url) == OSV_URL
    assert json.loads(request.content) == {
        "version": "1.3.0",
        "package": {"name": "left-pad", "ecosystem": "npm"},
    }


def test_check_package_raises_on_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _use_mock_osv(monkeypatch, lambda request: httpx.Response(500, json={"error": "boom"}))

    with pytest.raises(httpx.HTTPStatusError):
        asyncio.run(server.check_package("PyPI", "httpx", "0.28.1"))


def test_check_package_raises_on_bad_request(monkeypatch: pytest.MonkeyPatch) -> None:
    _use_mock_osv(monkeypatch, lambda request: httpx.Response(400, json={}))

    with pytest.raises(httpx.HTTPStatusError):
        asyncio.run(server.check_package("PyPI", "", "0.28.1"))


def test_check_package_raises_on_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host", request=request)

    _use_mock_osv(monkeypatch, fail)

    with pytest.raises(httpx.RequestError):
        asyncio.run(server.check_package("PyPI", "httpx", "0.28.1"))


def test_preprocess_passes_through_entry_without_id() -> None:
    result = VulnResult.model_validate({"summary": "ignored"}, context=_context())

    assert result.vuln_id is None
    assert result.vuln_summary is None


# --- get_package_result with a semaphore -------------------------------------


def test_get_package_result_accepts_semaphore() -> None:
    async def run() -> PackageResult:
        sem = asyncio.Semaphore(1)
        transport = httpx.MockTransport(
            lambda request: httpx.Response(200, json={"vulns": [OSV_VULN_FIXED]})
        )
        async with httpx.AsyncClient(transport=transport) as client:
            return await get_package_result(client, "PyPI", "httpx", "0.19.0", sem=sem)

    result = asyncio.run(run())

    assert result.count == 1
    assert result.vulnerabilities[0].fixed_version == "0.23.0"


def test_get_package_result_releases_semaphore_on_http_error() -> None:
    async def run() -> asyncio.Semaphore:
        sem = asyncio.Semaphore(1)
        transport = httpx.MockTransport(lambda request: httpx.Response(500, json={}))
        async with httpx.AsyncClient(transport=transport) as client:
            with pytest.raises(httpx.HTTPStatusError):
                await get_package_result(client, "PyPI", "httpx", "0.19.0", sem=sem)
        return sem

    sem = asyncio.run(run())

    assert not sem.locked()


# --- ScanResult ---------------------------------------------------------------


def test_scan_result_rejects_negative_total_checked() -> None:
    with pytest.raises(ValidationError):
        ScanResult(packages=[], source="uv.lock", total_checked=-1)


# --- scan_manifest ------------------------------------------------------------


def _osv_by_package(
    vulnerable: dict[str, list[dict[str, Any]]],
) -> Callable[[httpx.Request], httpx.Response]:
    """Return OSV vulns for package names in ``vulnerable`` and no vulns for any other."""

    def handler(request: httpx.Request) -> httpx.Response:
        name = json.loads(request.content)["package"]["name"]
        return httpx.Response(200, json={"vulns": vulnerable.get(name, [])})

    return handler


def test_scan_manifest_returns_only_vulnerable_packages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("httpx==0.19.0\nrequests==2.31.0\nclick==8.1.7\n", encoding="utf-8")
    _use_mock_osv(monkeypatch, _osv_by_package({"httpx": [OSV_VULN_FIXED, OSV_VULN_NO_FIX]}))

    result = asyncio.run(server.scan_manifest(str(path)))

    assert isinstance(result, ScanResult)
    assert result.source == str(path)
    assert result.total_checked == 3
    assert len(result.packages) == 1
    assert result.packages[0].package == "httpx"
    assert result.packages[0].version == "0.19.0"
    assert result.packages[0].count == 2


def test_scan_manifest_clean_manifest_has_no_packages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "uv.lock"
    path.write_text(
        '[[package]]\nname = "httpx"\nversion = "0.28.1"\n\n'
        '[[package]]\nname = "click"\nversion = "8.1.7"\n',
        encoding="utf-8",
    )
    _use_mock_osv(monkeypatch, _osv_by_package({}))

    result = asyncio.run(server.scan_manifest(str(path)))

    assert result.packages == []
    assert result.total_checked == 2


def test_scan_manifest_queries_with_manifest_ecosystem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "package-lock.json"
    path.write_text(
        json.dumps({"packages": {"node_modules/left-pad": {"version": "1.3.0"}}}),
        encoding="utf-8",
    )
    seen = _use_mock_osv(monkeypatch, _osv_by_package({}))

    asyncio.run(server.scan_manifest(str(path)))

    assert [json.loads(request.content) for request in seen] == [
        {"version": "1.3.0", "package": {"name": "left-pad", "ecosystem": "npm"}}
    ]


def test_scan_manifest_empty_file_sends_no_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("", encoding="utf-8")
    seen = _use_mock_osv(monkeypatch, _osv_by_package({}))

    result = asyncio.run(server.scan_manifest(str(path)))

    assert result == ScanResult(packages=[], source=str(path), total_checked=0)
    assert seen == []


def test_scan_manifest_rejects_unsupported_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "poetry.lock"
    path.write_text("", encoding="utf-8")
    seen = _use_mock_osv(monkeypatch, _osv_by_package({}))

    with pytest.raises(ValueError, match="Unsupported dependency file"):
        asyncio.run(server.scan_manifest(str(path)))
    assert seen == []


def test_scan_manifest_propagates_http_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("httpx==0.28.1\n", encoding="utf-8")
    _use_mock_osv(monkeypatch, lambda request: httpx.Response(500, json={}))

    with pytest.raises(httpx.HTTPStatusError):
        asyncio.run(server.scan_manifest(str(path)))


def test_scan_manifest_limits_concurrent_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("".join(f"pkg{i}==1.0.0\n" for i in range(8)), encoding="utf-8")
    monkeypatch.setattr(server, "MAX_CONCURRENT_SCANS", 2)
    in_flight = 0
    peak = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        server,
        "AsyncClient",
        lambda **kwargs: httpx.AsyncClient(transport=transport, **kwargs),
    )

    result = asyncio.run(server.scan_manifest(str(path)))

    assert result.total_checked == 8
    assert peak == 2


def test_main_starts_the_server(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(server.mcp, "run", lambda: calls.append("run"))

    server.main()

    assert calls == ["run"]
