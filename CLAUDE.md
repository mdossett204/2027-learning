# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository purpose

A personal learning repo. MCP (Model Context Protocol) servers live under `mcp/servers/<server-name>/`, each self-contained with its own dependency config, `.venv`, and `README.md`. Servers managed with uv have a `pyproject.toml` and `uv.lock` instead of a `requirements.txt`.

## pkg-vulncheck (`mcp/servers/pkg-vulncheck/`)

A stdio MCP server built on the `mcp` Python SDK v2 (`from mcp.server import MCPServer`, tools registered with `@mcp.tool()`). It is packaged with uv: the code lives in `src/pkg_vulncheck/`, where `server.py` holds the MCP tool, `models.py` the Pydantic models, and `pkg_tools.py` the OSV.dev query and the dependency-file readers. `pyproject.toml` defines the `pkg-vulncheck` console script (`pkg_vulncheck.server:main`) and the build backend (`uv_build`).

It exposes one tool, `check_package(ecosystem, name, version) -> PackageResult`, which POSTs to the OSV.dev query API (`https://api.osv.dev/v1/query`) with `httpx.AsyncClient`. The response is validated into Pydantic models:

- `VulnResult`: `vuln_id`, `vuln_summary`, `aliases`, `severity`, `fixed_version`. A `model_validate` `before` hook flattens each raw OSV entry and picks the `fixed` event for the matching package name and ecosystem.
- `PackageResult`: `package`, `ecosystem`, `version`, `count`, `vulnerabilities` (a list of `VulnResult`). `count` is `0` and `vulnerabilities` is empty when there are no known vulnerabilities.
- `LockedPackage`: `name`, `version`. Returned by the dependency-file readers.

`pkg_tools.load_file(path)` is the public entry point for reading `package-lock.json`, `Pipfile.lock`, `uv.lock` and `requirements.txt`. The per-format `_parse_*` helpers stay private. `uv.lock` returns every `[[package]]` entry with a version, skipping the project itself (`editable` or `virtual` source), and does no platform or fork filtering.

HTTP errors propagate through `raise_for_status()` and are not caught.

The tool's docstring is the description MCP clients see, so keep its Args/Returns accurate when you change the tool or its models.

### Setup and run

Run these from `mcp/servers/pkg-vulncheck/`. Python is pinned to 3.14 in `.python-version`, and `requires-python` is `>=3.14.7`:

```bash
uv sync                                                    # create .venv and install from uv.lock
uv run pkg-vulncheck                                       # start the stdio server (same as main())
npx @modelcontextprotocol/inspector@latest uv run pkg-vulncheck   # interactive testing via MCP Inspector
```

Add or change dependencies with `uv add <pkg>` (or `uv remove`) so `pyproject.toml` and `uv.lock` stay in step. Don't edit `uv.lock` by hand.

The `__main__` block in `src/pkg_vulncheck/server.py` has a commented-out smoke test that calls `check_package` directly without a client. To use it, uncomment the `asyncio` import and the `asyncio.run(...)` line, then run `uv run python -m pkg_vulncheck.server`. Note that `python server.py` no longer works, because the module is under `src/`.

### Lint, format, type check, and security

Dev tools are configured in `pyproject.toml`. Run them from `mcp/servers/pkg-vulncheck/`:

```bash
uv run ruff check --fix src tests   # lint, including bandit-style security rules (S)
uv run ruff format src tests
uv run mypy                         # strict, src/ and tests/
uv lock --check                     # uv.lock matches pyproject.toml
uv audit --preview-features audit-command   # known vulnerabilities in locked deps
```

### Tests and coverage

Tests live in `tests/test_server.py` (the tool and `VulnResult`) and `tests/test_pkg_tools.py` (the dependency-file readers). They mock OSV.dev with `httpx.MockTransport`, so they never hit the network. Run them with `uv run pytest`. The default options in `pyproject.toml` also report coverage. pytest fails if coverage drops below 90% (`fail_under`), and branch coverage is on. `assert` is allowed in tests only (`S101` is ignored for `tests/**`).

### Git hooks

The root `.pre-commit-config.yaml` has three stages. Install all of them once from the repo root:

```bash
uv run --project mcp/servers/pkg-vulncheck pre-commit install
```

- **pre-commit** (every commit): trailing whitespace, EOF newline, YAML/TOML validity, merge markers, large files, private keys, gitleaks secret scanning, ruff format and check, mypy, and `uv lock --check`.
- **commit-msg**: Conventional Commits, for example `feat(pkg-vulncheck): add coverage gate`. Allowed types are `feat fix docs style refactor perf test build ci chore revert`.
- **pre-push** (slower): pytest with coverage, and `uv audit`. `uv audit` needs network access.

Gitleaks is a system binary, not a Python package. Install it on each machine (`brew install gitleaks` on macOS). Run any stage on demand with `uv run --project mcp/servers/pkg-vulncheck pre-commit run --all-files` (or `--hook-stage pre-push`). `--all-files` only sees git-tracked files, so check untracked files by passing them explicitly.
