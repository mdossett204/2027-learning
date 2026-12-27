# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository purpose

A personal learning repo. MCP (Model Context Protocol) servers live under `mcp/servers/<server-name>/`, each self-contained with its own `requirements.txt`, `.venv`, and `README.md`.

## pkg-vulncheck (`mcp/servers/pkg-vulncheck/`)

A stdio MCP server built on the `mcp` Python SDK v2 (`from mcp.server import MCPServer`, tools registered with `@mcp.tool()`). It exposes one tool, `check_package(ecosystem, name, version)`, which POSTs to the OSV.dev query API (`https://api.osv.dev/v1/query`) with `httpx.AsyncClient` and returns the `vulns` array (empty if there are no known vulnerabilities). HTTP errors propagate through `raise_for_status()` and are not caught.

The tool's docstring is the description MCP clients see, so keep its Args/Returns accurate when you change the tool.

### Setup and run

Run these from `mcp/servers/pkg-vulncheck/` (Python 3.14 venv):

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
npx @modelcontextprotocol/inspector@latest python3 server.py   # interactive testing via MCP Inspector
```

`python server.py` on its own starts the stdio server (`mcp.run()`). A commented-out smoke-test call in the `__main__` block can be swapped back in to call `check_package` directly without a client.

### Tests

`tests/` exists but is empty, and pytest isn't in `requirements.txt` yet.
