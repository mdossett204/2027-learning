"""Tests for pkg_vulncheck.server.

The OSV.dev API is mocked with httpx.MockTransport, so these tests never touch the network.
"""

import asyncio
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from pkg_vulncheck import server
from pkg_vulncheck.models import PackageResult, VulnResult, _normalize_pkg_name
from pkg_vulncheck.pkg_tools import OSV_URL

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
    # The fixed event belongs to httpx, so a lookup for another package must not pick it up.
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
    # Entries without an OSV id are not flattened, so no fields are filled from them.
    result = VulnResult.model_validate({"summary": "ignored"}, context=_context())

    assert result.vuln_id is None
    assert result.vuln_summary is None


def test_main_starts_the_server(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(server.mcp, "run", lambda: calls.append("run"))

    server.main()

    assert calls == ["run"]
