# MCP Static Hosting

Publish single files over Streamable HTTP MCP. Each save is immediately visible and adds an immutable SQLite revision. HTML runs in a sandboxed iframe with a version picker above it.

```sh
export MCP_TOKEN="$(openssl rand -hex 32)"
go run .
```

Connect to `http://127.0.0.1:8080/mcp` with `Authorization: Bearer $MCP_TOKEN`.

- `artifact_save` creates a page with `{"path":"guide","expected_version":0,"content":"<h1>Guide</h1>"}`.
- `artifact_get` reads a path and optional version. Edit locally and save the complete content with the current `expected_version`. Use `new_path` to move or `restore_version` to roll back.
- `artifact_list` lists pages or, with a path, its history.
- `artifact_delete` takes a path and `expected_version`. It appends a deletion marker and takes every link offline. MCP retains the history. To republish all file versions, save with the marker’s version as `expected_version` and an earlier file as `restore_version`.

**Pages are private only behind an authenticating proxy.** Signed-in users see all versions. Use `/guide` for auto-refreshing latest, `/guide/v/1` for a snapshot and `/guide/v/1/raw` for the file. Old paths stay reserved. Limit 2 MiB per revision. Use self-contained HTML or absolute HTTPS asset URLs.

Run one replica behind HTTPS. Set `BASE_URL` to the public origin and `MCP_TOKEN` to a random secret. The container listens on port 8080 and stores `DATABASE_PATH` at `/data/artifacts.db`. Mount writable storage at `/data`.

Route every path through login except MCP, OAuth discovery and token exchange: `/mcp`, `/.well-known/` and `/oauth/token`.

For ChatGPT or Claude, choose OAuth on `/mcp` with automatic client identification (CIMD). Set `TRUSTED_CONSENT_ADDR=:8081` and route `/oauth/authorize` through login to that isolated port. Block direct access: anyone reaching it can grant all tools. Grants expire after 30 days.

Set `LOG_FORMAT=json` for structured HTTP, MCP, revision and OAuth logs on stdout.
