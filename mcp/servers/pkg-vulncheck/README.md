# pkg-vulncheck

A local MCP server that checks a package version for known vulnerabilities using the [OSV.dev](https://osv.dev) query API.

It exposes two tools over stdio:

- `check_package` checks one package version.
- `scan_manifest` checks every package in a dependency file such as `uv.lock` or `package-lock.json`.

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

| Argument    | Type  | Description                                                                    |
|-------------|-------|--------------------------------------------------------------------------------|
| `ecosystem` | `str` | Case-sensitive ecosystem name, such as `PyPI`, `npm`, or `Go`.                 |
| `name`      | `str` | Exact package name within that ecosystem.                                      |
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

## Tool: `scan_manifest`

| Argument    | Type  | Description                                                                                     |
|-------------|-------|-------------------------------------------------------------------------------------------------|
| `file_path` | `str` | Path to a supported dependency file: `Pipfile.lock`, `uv.lock`, `requirements.txt`, or `package-lock.json`. |

### Result

The tool returns a `ScanResult`:

```json
{
  "source": "/path/to/uv.lock",
  "total_checked": 42,
  "packages": [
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
  ]
}
```

- `source` is the `file_path` as given.
- `total_checked` is the number of packages read from the file.
- `packages` lists only packages with at least one known vulnerability. Clean packages are left out.

Packages are checked concurrently, with at most 10 OSV requests in flight at once (`MAX_CONCURRENT_SCANS` in `server.py`). An unsupported file name raises `ValueError`. If one OSV request fails, the error is raised and the whole scan fails.

## Reading dependency files

`pkg_vulncheck.pkg_tools.load_file(path)` reads a dependency file and returns `(ecosystem, packages)`. `packages` is a list of `LockedPackage(name, version)` models. The file type is chosen from the file name:

| File                 | Ecosystem | What is read                                                                                                  |
|----------------------|-----------|---------------------------------------------------------------------------------------------------------------|
| `package-lock.json`  | `npm`     | Every installed copy, including nested ones. Lockfile v1, v2 and v3 are supported.                             |
| `Pipfile.lock`       | `PyPI`    | `default` and `develop` sections. Entries with no version (git or editable) are skipped.                       |
| `uv.lock`            | `PyPI`    | Every `[[package]]` entry with a version. The project's own entry (`editable` or `virtual` source) is skipped. |
| `requirements.txt`   | `PyPI`    | Only `name==version` pins. Comments, markers, extras, hash options and option lines such as `-r` are ignored.  |

Other file names raise `ValueError`. The `scan_manifest` tool uses this helper.

## Project layout

```
pyproject.toml              # project metadata, dependencies, and the pkg-vulncheck script
uv.lock                     # locked dependency versions
.python-version             # pins Python 3.14
src/pkg_vulncheck/
  server.py                 # MCPServer instance, check_package and scan_manifest tools
  models.py                 # Pydantic models: VulnResult, PackageResult, LockedPackage, ScanResult
  pkg_tools.py              # OSV.dev query (get_package_result) and dependency-file readers (load_file)
tests/
  test_server.py            # check_package, scan_manifest and VulnResult tests, with OSV.dev mocked
  test_pkg_tools.py         # dependency-file reader tests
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

The tests mock OSV.dev and use inline or temporary files, so they run offline:

```bash
uv run pytest
```

Coverage is reported on every run. pytest fails if coverage drops below 90%.

To smoke-test without a client, uncomment the `asyncio` lines in the `__main__` block of `src/pkg_vulncheck/server.py`, then run `uv run python -m pkg_vulncheck.server`.
