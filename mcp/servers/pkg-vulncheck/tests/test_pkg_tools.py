"""Tests for the dependency-file parsers in pkg_vulncheck.pkg_tools.

All inputs are inline strings or pytest tmp_path files, so these tests never touch the network.
"""

import json
from pathlib import Path

import pytest

from pkg_vulncheck.models import LockedPackage
from pkg_vulncheck.pkg_tools import (
    DependencyFile,
    _parse_package_lock_json,
    _parse_pipfile_lock,
    _parse_requirements_txt,
    _parse_uv_lock,
    load_file,
)

# --- _parse_requirements_txt ---------------------------------------------------


def test_requirements_pins_are_parsed() -> None:
    content = "httpx==0.28.1\nrequests==2.32.0\n"

    assert _parse_requirements_txt(content) == [
        LockedPackage(name="httpx", version="0.28.1"),
        LockedPackage(name="requests", version="2.32.0"),
    ]


def test_requirements_skips_blank_lines_and_comment_only_lines() -> None:
    content = "\n# a comment\n   \nhttpx==0.28.1\n"

    assert _parse_requirements_txt(content) == [LockedPackage(name="httpx", version="0.28.1")]


def test_requirements_strips_inline_comments() -> None:
    assert _parse_requirements_txt("httpx==0.28.1  # pinned\n") == [
        LockedPackage(name="httpx", version="0.28.1")
    ]


def test_requirements_strips_environment_markers() -> None:
    content = 'requests==2.32.0 ; python_version >= "3.9"\n'

    assert _parse_requirements_txt(content) == [LockedPackage(name="requests", version="2.32.0")]


def test_requirements_strips_extras_from_name() -> None:
    assert _parse_requirements_txt("requests[socks]==2.32.0\n") == [
        LockedPackage(name="requests", version="2.32.0")
    ]


def test_requirements_ignores_unpinned_specifiers() -> None:
    assert _parse_requirements_txt("flask>=3.0\nhttpx\n") == []


def test_requirements_drops_hash_options_and_line_continuation() -> None:
    content = (
        "requests==2.31.0 \\\n"
        "    --hash=sha256:aaaa \\\n"
        "    --hash=sha256:bbbb\n"
        "httpx==0.28.1 \\\n"
        "    --hash=sha256:cccc\n"
    )

    assert _parse_requirements_txt(content) == [
        LockedPackage(name="requests", version="2.31.0"),
        LockedPackage(name="httpx", version="0.28.1"),
    ]


def test_requirements_skips_pin_with_no_version() -> None:
    assert _parse_requirements_txt("httpx==\n") == []


# --- _parse_package_lock_json --------------------------------------------------


def test_package_lock_reads_top_level_versions_v3() -> None:
    content = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app", "version": "1.0.0"},
                "node_modules/left-pad": {"version": "1.3.0"},
                "node_modules/@scope/pkg": {"version": "2.0.0"},
            },
        }
    )

    assert _parse_package_lock_json(content) == [
        LockedPackage(name="left-pad", version="1.3.0"),
        LockedPackage(name="@scope/pkg", version="2.0.0"),
    ]


def test_package_lock_keeps_nested_copies_as_separate_versions() -> None:
    content = json.dumps(
        {
            "packages": {
                "node_modules/semver": {"version": "7.6.0"},
                "node_modules/a/node_modules/semver": {"version": "5.7.2"},
                "packages/web": {"version": "0.1.0"},
            }
        }
    )

    assert _parse_package_lock_json(content) == [
        LockedPackage(name="semver", version="7.6.0"),
        LockedPackage(name="semver", version="5.7.2"),
    ]


def test_package_lock_skips_entries_without_version() -> None:
    content = json.dumps(
        {
            "packages": {
                "node_modules/linked": {"link": True, "resolved": "../linked"},
            }
        }
    )

    assert _parse_package_lock_json(content) == []


def test_package_lock_v1_keeps_nested_dependencies() -> None:
    content = json.dumps(
        {
            "lockfileVersion": 1,
            "dependencies": {
                "left-pad": {"version": "1.3.0"},
                "a": {"version": "1.0.0", "dependencies": {"left-pad": {"version": "0.0.1"}}},
            },
        }
    )

    assert _parse_package_lock_json(content) == [
        LockedPackage(name="left-pad", version="1.3.0"),
        LockedPackage(name="a", version="1.0.0"),
        LockedPackage(name="left-pad", version="0.0.1"),
    ]


# --- _parse_pipfile_lock -------------------------------------------------------


def test_pipfile_lock_combines_default_and_develop_and_strips_equals() -> None:
    content = json.dumps(
        {
            "default": {"httpx": {"version": "==0.28.1"}},
            "develop": {"pytest": {"version": "==9.2.0"}},
        }
    )

    assert _parse_pipfile_lock(content) == [
        LockedPackage(name="httpx", version="0.28.1"),
        LockedPackage(name="pytest", version="9.2.0"),
    ]


def test_pipfile_lock_skips_entries_without_version() -> None:
    content = json.dumps(
        {
            "default": {
                "httpx": {"version": "==0.28.1"},
                "my-git-dep": {"git": "https://example.com/repo.git", "ref": "abc123"},
            },
        }
    )

    assert _parse_pipfile_lock(content) == [LockedPackage(name="httpx", version="0.28.1")]


# --- _parse_uv_lock ------------------------------------------------------------


def test_uv_lock_reads_name_and_version_from_package_tables() -> None:
    content = '[[package]]\nname = "httpx"\nversion = "0.28.1"\n'

    assert _parse_uv_lock(content) == [LockedPackage(name="httpx", version="0.28.1")]


def test_uv_lock_returns_every_fork_entry_for_one_name() -> None:
    content = (
        "[[package]]\n"
        'name = "numpy"\n'
        'version = "1.26.4"\n'
        "resolution-markers = [\"python_full_version < '3.10'\"]\n"
        "\n"
        "[[package]]\n"
        'name = "numpy"\n'
        'version = "2.3.0"\n'
        "resolution-markers = [\"python_full_version >= '3.10'\"]\n"
    )

    assert _parse_uv_lock(content) == [
        LockedPackage(name="numpy", version="1.26.4"),
        LockedPackage(name="numpy", version="2.3.0"),
    ]


def test_uv_lock_skips_project_itself_editable_and_virtual() -> None:
    content = (
        "[[package]]\n"
        'name = "pkg-vulncheck"\n'
        'version = "0.1.0"\n'
        'source = { editable = "." }\n'
        "\n"
        "[[package]]\n"
        'name = "workspace-root"\n'
        'version = "0.2.0"\n'
        'source = { virtual = "." }\n'
        "\n"
        "[[package]]\n"
        'name = "httpx"\n'
        'version = "0.28.1"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )

    assert _parse_uv_lock(content) == [LockedPackage(name="httpx", version="0.28.1")]


def test_uv_lock_keeps_platform_only_packages() -> None:
    content = (
        "[[package]]\n"
        'name = "pywin32"\n'
        'version = "308"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )

    assert _parse_uv_lock(content) == [LockedPackage(name="pywin32", version="308")]


# --- load_file ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "content", "expected_ecosystem"),
    [
        ("package-lock.json", "{}", "npm"),
        ("Pipfile.lock", "{}", "PyPI"),
        ("uv.lock", "", "PyPI"),
        ("requirements.txt", "", "PyPI"),
    ],
)
def test_load_file_returns_ecosystem_for_each_supported_file(
    tmp_path: Path, filename: str, content: str, expected_ecosystem: str
) -> None:
    path = tmp_path / filename
    path.write_text(content, encoding="utf-8")

    ecosystem, _ = load_file(path)

    assert ecosystem == expected_ecosystem


def test_load_file_parses_requirements_file(tmp_path: Path) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text(
        "httpx==0.28.1  # pinned\nrequests[socks]==2.31.0 \\\n    --hash=sha256:aaaa\n",
        encoding="utf-8",
    )

    ecosystem, packages = load_file(str(path))

    assert ecosystem == "PyPI"
    assert packages == [
        LockedPackage(name="httpx", version="0.28.1"),
        LockedPackage(name="requests", version="2.31.0"),
    ]


def test_load_file_dispatches_package_lock_json(tmp_path: Path) -> None:
    path = tmp_path / "package-lock.json"
    path.write_text(json.dumps({"packages": {"node_modules/left-pad": {"version": "1.3.0"}}}))

    ecosystem, packages = load_file(path)

    assert ecosystem == "npm"
    assert packages == [LockedPackage(name="left-pad", version="1.3.0")]


def test_load_file_dispatches_uv_lock(tmp_path: Path) -> None:
    path = tmp_path / "uv.lock"
    path.write_text('[[package]]\nname = "httpx"\nversion = "0.28.1"\n', encoding="utf-8")

    ecosystem, packages = load_file(path)

    assert ecosystem == "PyPI"
    assert packages == [LockedPackage(name="httpx", version="0.28.1")]


def test_load_file_rejects_unsupported_file(tmp_path: Path) -> None:
    path = tmp_path / "poetry.lock"
    path.write_text("", encoding="utf-8")

    with pytest.raises(ValueError, match=r"Unsupported dependency file: poetry\.lock"):
        load_file(path)


def test_dependency_file_values_match_filenames() -> None:
    assert DependencyFile("uv.lock") is DependencyFile.UV_LOCK
    assert DependencyFile.PACKAGE_LOCK_JSON.ecosystem == "npm"


def test_package_lock_v1_entry_without_version_still_walks_its_dependencies() -> None:
    content = json.dumps(
        {
            "lockfileVersion": 1,
            "dependencies": {
                "bundle": {"dependencies": {"left-pad": {"version": "1.3.0"}}},
            },
        }
    )

    assert _parse_package_lock_json(content) == [LockedPackage(name="left-pad", version="1.3.0")]


def test_requirements_ignores_option_lines_and_editable_installs() -> None:
    content = (
        "-r base.txt\n--index-url https://example.com/simple\n-e ./local-project\nhttpx==0.28.1\n"
    )

    assert _parse_requirements_txt(content) == [LockedPackage(name="httpx", version="0.28.1")]


def test_requirements_handles_windows_line_endings() -> None:
    assert _parse_requirements_txt("httpx==0.28.1\r\nrequests==2.32.0\r\n") == [
        LockedPackage(name="httpx", version="0.28.1"),
        LockedPackage(name="requests", version="2.32.0"),
    ]
