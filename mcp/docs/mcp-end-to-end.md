# MCP end to end, using pkg-vulncheck

This doc explains how one MCP server works from start to finish, using the `pkg-vulncheck` server in this repo as the example. It is a living doc. Update it when the code changes.

- Server code: `mcp/servers/pkg-vulncheck/src/pkg_vulncheck/server.py`
- Last updated: 2026-12-30
- Protocol version: 2025-11-25
- SDK: `mcp` Python SDK v2 (`from mcp.server import MCPServer`), stdio transport

---

## 1. The three parts

```
┌──────────────────────────── Host (MCP Inspector, or Claude Desktop) ────────────────────────────┐
│                                                                                                 │
│   ┌──────────────────────────────┐                                                              │
│   │ Client (one per server)      │ ◄── JSON-RPC over stdio ──►  Server: pkg-vulncheck (Python)  │
│   └──────────────────────────────┘                                                              │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

- **Host**: the app the person uses. It owns the UI, and in a real product it owns the LLM. The Inspector is the host here.
- **Client**: a connector inside the host. It holds exactly one connection to one server, and it speaks JSON-RPC for that connection.
- **Server**: the program that exposes capabilities (tools, resources, prompts). Here it is `pkg-vulncheck`, started as a child process by the host. It talks over stdin and stdout.

Each server gets its own client. Two servers means two clients, each with its own connection.

---

## 2. JSON-RPC basics

Every message is JSON with `"jsonrpc": "2.0"`.

| Kind | Fields | Example |
|---|---|---|
| Request | `id`, `method`, `params` | `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` |
| Response (success) | `id`, `result` | `{"jsonrpc":"2.0","id":1,"result":{...}}` |
| Response (protocol error) | `id`, `error` (`code`, `message`) | `{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"..."}}` |
| Notification | `method`, `params`, no `id` | `{"jsonrpc":"2.0","method":"notifications/initialized"}` |

Rules to remember:

- The response uses the same `id` as the request. That's how the client matches them up.
- A notification has no `id`, so the other side never replies to it.

---

## 3. Lifecycle: from connect to first call

This is the handshake, in the order it happens when you click **Connect** in the Inspector.

**Step 1. `initialize`** (client to server, request)

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "protocolVersion": "2025-11-25",
    "capabilities": {},
    "clientInfo": { "name": "mcp-inspector", "version": "..." }
  }
}
```

The client states the protocol version it wants and what it supports.

**Step 2. The initialize result** (server to client, response)

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "protocolVersion": "2025-11-25",
    "capabilities": { "tools": {} },
    "serverInfo": { "name": "pkg-vulncheck", "version": "..." }
  }
}
```

- `protocolVersion`: the version the server agreed to. If the server doesn't know the client's version, it answers with a version it does support.
- `capabilities`: what the server offers. `pkg-vulncheck` only registers a tool, so it reports `tools`.
- `serverInfo`: the name from `MCPServer("pkg-vulncheck")`. The version is filled in by the SDK.

**Step 3. `notifications/initialized`** (client to server, notification)

```json
{ "jsonrpc": "2.0", "method": "notifications/initialized" }
```

No `id`, so the server sends no reply. After this message, the connection is ready for normal requests.

**Step 4. Normal requests.** For example, `tools/list` to get the tool catalog, and `tools/call` to run a tool.

> **Newer protocol versions:** The SDK in this repo also supports protocol version `2026-07-28`, which drops this handshake. Each request in that version carries its own envelope, and `server/discover` replaces `initialize`. Which path the Inspector uses depends on the version it negotiates. Check the Inspector's message log to see which one you got.

---

## 4. Capabilities

A server declares which kinds of things it offers. Each kind has a different controller.

| Capability | Who decides to use it | What it is | `pkg-vulncheck` |
|---|---|---|---|
| **Tools** | The model decides when to call one (the person in the Inspector) | Functions with input and output schemas | Yes: `check_package` |
| **Resources** | The application decides what to read | Read-only data, such as files or records, identified by URI | No |
| **Prompts** | The user picks one | Reusable message templates | No |

The client also has capabilities (for example sampling, roots, and elicitation). This server doesn't use them.

The Inspector has no LLM, so a person makes the tool choice there. In a real host such as Claude Desktop, the attached LLM makes it.

---

## 5. The tool: `check_package`

### 5.1 Tool listing

The client asks with `tools/list`:

```json
{ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }
```

The server replies with a list of tools. Each tool has a `name`, a `description`, an `inputSchema`, and (for tools with structured output) an `outputSchema`. For `check_package`, these come from the code:

| Field | Source in `server.py` |
|---|---|
| `name` | The function name, `check_package` |
| `description` | The docstring, including the Args and Returns sections. The Args section describes each input for the model. |
| `inputSchema` | The function parameters: `ecosystem`, `name`, `version`, all strings, all required |
| `outputSchema` | The return annotation, `PackageResult`, and its nested `VulnResult`. Field descriptions are included. |

The host turns each entry into a tool definition for its LLM. In the Inspector, the definition is shown to the person and nothing calls a model.

### 5.2 Calling the tool

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "name": "check_package",
    "arguments": { "ecosystem": "PyPI", "name": "httpx", "version": "0.19.0" }
  }
}
```

What happens on the server, in order:

1. The SDK checks `arguments` against `inputSchema`.
2. `check_package` sends a POST to `https://api.osv.dev/v1/query` with the version and package.
3. OSV returns a `vulns` list (possibly empty). Each entry is a raw OSV record.
4. Each raw record is validated into a `VulnResult`. A `model_validate` hook flattens it and picks the `fixed` version that matches this package name and ecosystem.
5. The function returns a `PackageResult`. The SDK validates it against `outputSchema`, then sends it back as `structuredContent`. It also sends a text copy in `content`, so clients that ignore structured results still get the data.

### 5.3 A successful result (illustrative)

Values are placeholders. Real OSV data will differ.

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "result": {
    "content": [{ "type": "text", "text": "{\"package\":\"httpx\", ...}" }],
    "structuredContent": {
      "package": "httpx",
      "ecosystem": "PyPI",
      "version": "0.19.0",
      "count": 1,
      "vulnerabilities": [
        {
          "vuln_id": "GHSA-xxxx-xxxx-xxxx",
          "vuln_summary": "Short description",
          "aliases": ["CVE-YYYY-NNNN"],
          "severity": "HIGH",
          "fixed_version": "0.23.0"
        }
      ]
    },
    "isError": false
  }
}
```

If there are no known vulnerabilities, `count` is `0` and `vulnerabilities` is `[]`. That is a normal success, not an error.

---

## 6. Errors: protocol errors and tool errors

There are two kinds of failure. The difference is where the failure is reported.

### 6.1 Protocol error

A JSON-RPC `error` object comes back, and there is no `result`. The request itself is wrong or the server can't handle it at the protocol level. Examples:

- A method the server doesn't know, such as `tools/unknown`.
- An unsupported protocol version during `initialize`.
- A malformed request.

```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "error": { "code": -32601, "message": "Method not found" }
}
```

### 6.2 Tool error

A normal `result` comes back, with `isError: true`. The request was well formed, and the tool ran or was attempted, but it failed. The text says why.

```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "result": {
    "content": [{ "type": "text", "text": "Error executing tool check_package" }],
    "isError": true
  }
}
```

In this SDK, these cases all become tool errors:

- An exception from the tool body, such as an HTTP 4xx or 5xx from OSV, or a network timeout. The server logs the real exception. The client sees `Error executing tool check_package`, so internal details stay on the server.
- Arguments that fail validation against `inputSchema`.
- A tool name that isn't registered. The SDK raises `Unknown tool: <name>` and returns it as a tool error.

The code for this is in `mcp/server/mcpserver/server.py` (`_handle_call_tool`). Any `ToolError` or `ValidationError` is caught and returned as `CallToolResult(is_error=True)`.

---

## 7. Try it in the MCP Inspector

From `mcp/servers/pkg-vulncheck/`:

```bash
npx @modelcontextprotocol/inspector@latest uv run pkg-vulncheck
```

1. Click **Connect**. Watch the message log for `initialize`, the result, and `notifications/initialized`.
2. Open the **Tools** tab and click **List Tools**. Compare the result with section 5.1.
3. Select `check_package`, fill in `PyPI`, `httpx`, `0.19.0`, and click **Run Tool**. Compare the result with section 5.3.
4. Try an error. Set `ecosystem` to an empty string, or disconnect the network and run again. Compare the result with section 6.2.
5. Try an unknown tool name, if the Inspector lets you send a raw request. Check whether the response is a protocol error (section 6.1) or a tool error (section 6.2).

---

## 8. Code map

| Piece | Where | Role |
|---|---|---|
| Server instance | `server.py`: `mcp = MCPServer("pkg-vulncheck")` | Creates the server and its name |
| Input and output models | `server.py`: `VulnResult`, `PackageResult` | Define the output schema and validate OSV data |
| Tool | `server.py`: `check_package` with `@mcp.tool()` | Registers the tool, sends the OSV request, returns the result |
| Entry point | `server.py`: `main()` calls `mcp.run()`. The script name is in `pyproject.toml` under `[project.scripts]` | Starts the stdio server |
| Tests | `tests/test_server.py` | Run against a mocked OSV, with no network |
