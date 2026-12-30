# pkg-vulncheck

A local MCP server that checks a package version for known vulnerabilities using the [OSV.dev](https://osv.dev) query API.

It exposes one tool, `check_package`, over stdio.

## Requirements

- Python 3.14.7 or newer (the repo pins 3.14 in `.python-version`)
- [uv](https://docs.astral.sh/uv/)
- Node.js, only if you want to use the MCP Inspector

## Setup

From this directory:

```bash
uv sync
```

This creates `.venv` and installs the dependencies pinned in `uv.lock`.

## Run

Start the stdio server:

```bash
uv run pkg-vulncheck
```

Test it interactively with the MCP Inspector:

```bash
npx @modelcontextprotocol/inspector@latest uv run pkg-vulncheck
```

To add a dependency, use `uv add <package>`. This updates both `pyproject.toml` and `uv.lock`.

## Tool: `check_package`

| Argument    | Type  | Description                                                                   |
|-------------|-------|-------------------------------------------------------------------------------|
| `ecosystem` | `str` | Case-sensitive ecosystem name, such as `PyPI`, `npm`, or `Go`.                |
| `name`      | `str` | Exact package name within that ecosystem.                                     |
| `version`   | `str` | A specific resolved version, such as `2.4.1`. Version ranges are not accepted. |

### Result

The tool returns a `PackageResult`. The example below is illustrative, with placeholder IDs and values, not real OSV output:

```json
{
  "package": "httpx",
  "ecosystem": "PyPI",
  "version": "0.19.0",
  "count": 1,
  "vulnerabilities": [
    {
      "vuln_id": "GHSA-xxxx-xxxx-xxxx",
      "vuln_summary": "Short description of the issue",
      "aliases": ["CVE-YYYY-NNNN"],
      "severity": "HIGH",
      "fixed_version": "0.23.0"
    }
  ]
}
```

- `count` is the number of vulnerabilities OSV returns for that version. If there are none, `count` is `0` and `vulnerabilities` is an empty list.
- `fixed_version` is the first `fixed` version listed for this package and ecosystem. It is `null` if OSV lists none.
- `severity` comes from OSV's `database_specific.severity` field and can be `null`.

HTTP errors from OSV (4xx and 5xx) and network errors or timeouts are raised, not caught.

## Project layout

```
pyproject.toml          # project metadata, dependencies, and the pkg-vulncheck script
uv.lock                 # locked dependency versions
.python-version         # pins Python 3.14
src/pkg_vulncheck/
  server.py             # MCPServer instance, the check_package tool, and Pydantic models
tests/                  # empty for now
```

## Lint, format, type check, and security

```bash
uv run ruff check --fix src tests           # lint, including security rules (S)
uv run ruff format src tests                # format
uv run mypy                                 # strict type check on src/ and tests/
uv lock --check                             # uv.lock matches pyproject.toml
uv audit --preview-features audit-command   # known vulnerabilities in locked deps
```

Gitleaks scans for secrets. It's a system binary, so install it once with `brew install gitleaks` on macOS.

## Git hooks

The repo-root `.pre-commit-config.yaml` sets up three stages. Install them once from the repo root:

```bash
uv run --project mcp/servers/pkg-vulncheck pre-commit install
```

- **On commit:** whitespace and file checks, gitleaks, ruff, mypy, and the lock check.
- **On commit message:** Conventional Commits, such as `feat(pkg-vulncheck): add coverage gate`.
- **On push:** pytest with coverage, and `uv audit`. `uv audit` needs network access.

## Testing

Tests are in `tests/test_server.py`. They mock OSV.dev, so they run offline:

```bash
uv run pytest
```

Coverage is reported on every run. pytest fails if coverage drops below 90%.

To smoke-test without a client, uncomment the `asyncio` lines in the `__main__` block of `src/pkg_vulncheck/server.py`, then run `uv run python -m pkg_vulncheck.server`.
