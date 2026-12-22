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

**Pages are private only behind an authenticating proxy.** Signed-in users see all versions. Use `/guide` for auto-refreshing latest, `/guide/v/1` for a snapshot and `/guide/v/1/raw` for the file. Old paths stay reserved. The root `/` lists each online file once by last modification, newest first. Protect it through the same login proxy as the viewer and raw files.

## Reusing assets

Save each asset once with `artifact_save`. For example, send `{"path":"theme.css","expected_version":0,"media_type":"text/css","content":"body{color:navy}"}`. For a PNG use `media_type: "image/png"`, `encoding: "base64"` and standard base64 without a data URL prefix. Use the returned `raw_url` in the HTML, for example `<link rel="stylesheet" href="/theme.css/v/1/raw">` or `<img src="/logo.png/v/1/raw">`. Use HTTPS for styles and scripts.

Edit just the HTML with its own expected version. The embedded URL pins the asset version even after a rename or replacement. Use `artifact_list` for URLs and sizes without downloading any content. Deleting the asset takes its links offline everywhere.

## File and transport limits

Each file revision can contain **50 MiB (52,428,800 bytes)** of UTF-8 or decoded binary data, inclusive. Referenced assets have independent limits. SQLite stores a complete BLOB per revision. Budget disk space for history.

For files above 4 MiB use chunking:

1. Split the original bytes into chunks of up to 1 MiB. Call `artifact_upload_chunk` with `{"total_bytes":6,"offset":0,"content":"YWJj"}` for the first three bytes of an example six-byte file.
2. Repeat with the returned `upload_id`, the same `total_bytes`, `offset` equal to `next_offset`, and the separately base64-encoded next chunk (here `ZGVm`).
3. When `next_offset` equals `total_bytes`, call `artifact_save` with `path`, `expected_version`, `upload_id` and the desired media type. Omit content and encoding. Only this save publishes a revision. Staging is in memory, limited to 32 uploads and 50 MiB total, and expires after 15 idle minutes or restart.
4. To read large files use `artifact_get` with `chunk_number` starting at 1. Pin the version for subsequent calls. Decode each base64 result separately and stop at `size_bytes`.

Both HTTP and the MCP SDK cap the JSON request at 72 MiB including escaping and base64 overhead. Use base64 for heavily escaped text. With a Go memory target of 256 MiB or less (including the image default of 110 MiB), the request cap is 8 MiB and whole-file MCP reads are capped at 4 MiB. Chunking still supports 50 MiB. The SDK buffers multiple copies. Allow ample extra memory for concurrent operations, especially before raising GOMEMLIMIT. Ensure your proxy and client allow the chosen request size and can transfer each call within the server's 30-second read and 60-second write timeouts.

Run one replica behind HTTPS. Set `BASE_URL` to the public origin and `MCP_TOKEN` to a random secret. The container listens on port 8080 and stores `DATABASE_PATH` at `/data/artifacts.db`. Mount writable storage at `/data`.

Route every path through login except MCP, OAuth discovery and token exchange: `/mcp`, `/.well-known/` and `/oauth/token`.

For ChatGPT or Claude, choose OAuth on `/mcp` with automatic client identification (CIMD). Set `TRUSTED_CONSENT_ADDR=:8081` and route `/oauth/authorize` through login to that isolated port. Block direct access: anyone reaching it can grant all tools. Grants expire after 30 days.

Set `LOG_FORMAT=json` for structured HTTP, MCP, revision and OAuth logs on stdout.
