![Audio  /  Rust + MCP · Listening history](.github/readme.svg)

# Audible MCP

**Pick up where you left off in Audible. Check listening positions, search your library and export bookmarks and notes to Markdown.**

[Install](#installation) · [Sign in](#quick-start) · [Purchases](#purchasing-safety) · [Resources & Prompts](#mcp-resources-templates--prompts)

After signing in, list the positions of your in-progress books. Replace the sample ASIN with one from your library to save its annotations.

```sh
audible-mcp sync --all --status in_progress
audible-mcp export-notes B002V5BI6O -o notes.md
```

The [Audible](https://www.audible.com) client library and MCP server both run in Rust.

The client implements Audible's internal API, RSA-SHA256 ADP request signing, OAuth PKCE browser login, device registration/deregistration (logout), `audible-cli`-compatible AES-256-CBC auth file encryption/decryption (both `json` and `bytes` formats), legacy activation bytes extraction, and ADRM voucher decryption natively in Rust using [`rmcp`](https://crates.io/crates/rmcp).

## Features

- **63 MCP Tools (with full MCP `ToolAnnotations`)** covering library browsing/management, Whispersync cross-app playback position syncing (by ms, seconds, `H:MM:SS`, or chapter + offset, with `push` / `furthest` / `pull` strategies and batch library export), FionaCDE Sidecar bookmark/note/clip read/create/delete, cross-library annotation search (`search_annotations`), Markdown export, series listening roadmaps (`get_series_progress`), unencrypted companion PDF & cover art downloads, native ffmpeg-backed download/decrypt/convert of owned audiobooks to MP3, M4B, M4A, FLAC, WAV, OGG or OPUS using the account-scoped license key/IV (AAXC/ADRM) or legacy activation bytes (AAX/MPEG), pure-Rust local DRM-free audio playback (`.mp3`, `.m4a`, `.m4b`, `.flac`, `.wav`, `.ogg`) with automatic Whispersync pull/push, podcast episodes, content licenses, chapters, listening history, batched playback positions, listening time stats, achievement badges, catalog search, series books, bestsellers, new releases, similar books, recommendations, reviews, categories, wishlist, collections/shelves, credits, orders, membership info, OAuth token refresh, and a raw signed API escape hatch.
- **MCP Resources, Resource Templates & Prompts**:
  - **3 Static Resources**: `audible://profiles`, `audible://library/summary`, and `audible://whispersync`.
  - **5 Dynamic Resource Templates**: `audible://book/{asin}`, `audible://book/{asin}/chapters`, `audible://book/{asin}/annotations`, `audible://book/{asin}/notes.md`, and `audible://series/{asin}/progress`.
  - **4 Built-in MCP Prompts**: `continue_listening`, `study_notes`, `series_roadmap`, and `next_listen`.
- **Lazy Loading Mode (`--lazy` / `AUDIBLE_MCP_LAZY=1`)**:
  - **Lazy Client Cache**: Zero auth file I/O or network calls at server startup; clients are lazily decrypted and cached per profile on first tool call (and cached across requests per Worker isolate on WASM).
  - **Lazy Tool Discovery**: Exposes only 3 lightweight meta-tools (`search_tools` with multi-word tokenized ranking, `describe_tool`, `call_tool`) so LLM clients load minimal schema tokens up front and dynamically discover/invoke the Audible tools on demand.
- **Resilience & Security Hardening**:
  - A 30-second library cache per client for the most recent sort order with automatic mutation invalidation, bounded pagination, and concurrent podcast/annotation batching.
  - Native clients use bounded retries with `Retry-After` support on transient `429` / `502` / `503` / `504` responses for idempotent `GET` requests.
  - Strict ASIN / collection ID path-segment validation, read-only raw API allowlist, SSRF & size-capped streaming protection on asset downloads, atomic `0600` credential/config writes, and constant-time API key comparisons.
- **Stdio & Streamable HTTP** transports (`--transport stdio` or `--transport http` / `streamable-http`), with `GET /health`, graceful shutdown, and optional API key / Bearer token authentication (`--api-key` / `MCP_API_KEY`).
- **Drop-in `audible-cli` compatibility**: Reads existing `~/.audible/config.toml` profiles and plaintext, `json`-encrypted, or `bytes`-encrypted auth files, plus built-in `auth`, `logout`/`deregister`, `encrypt`, `decrypt`, `doctor`, `sync`, `export-notes`, `search-notes`, and `series` CLI subcommands.

## Installation

```bash
cargo install --path .
```

Or build a release binary:

```bash
cargo build --release
# binary at ./target/release/audible-mcp
```

## Quick Start

### 1. Authenticate with Audible

If you already use `audible-cli` (`~/.audible/config.toml`), `audible-mcp` picks up your primary profile automatically.

Otherwise, sign in with the built-in pure-Rust OAuth PKCE flow:

```bash
# Standard login
audible-mcp auth --locale us --profile default

# Login with AES-256-CBC encrypted auth file (json or bytes format)
audible-mcp auth --locale us --profile default --encrypt --format json
```

Verify your setup:

```bash
audible-mcp doctor --verify-api
```

### 2. Encrypt, Decrypt, or Logout

```bash
# Encrypt an existing plaintext auth file (or re-encrypt to json/bytes format)
audible-mcp encrypt ~/.audible/default.json --format json

# Decrypt an encrypted auth file (json or bytes) back to plaintext
audible-mcp decrypt ~/.audible/default.json

# Logout / deregister this device from Amazon (and optionally purge local credentials & config.toml entry)
audible-mcp logout --profile default --purge
```

### 3. Whispersync CLI, Notes Export & Non-DRM Downloads

```bash
# Read current Whispersync position (with chapter + offset and ACR)
audible-mcp sync B002V5BI6O

# Push a position from another app (supports --ms, --seconds, --hms, or --chapter + --chapter-offset-hms)
audible-mcp sync B002V5BI6O --hms 1:23:45 --strategy furthest

# Sync by chapter index (0-based) + offset
audible-mcp sync B002V5BI6O --chapter 4 --chapter-offset-hms 05:30

# Batch-export Whispersync positions for all in-progress books
audible-mcp sync --all --status in_progress

# Export bookmarks, notes, and clips to Markdown
audible-mcp export-notes B002V5BI6O -o notes.md

# Search bookmarks, notes, and clips across your entire library
audible-mcp search-notes --query "mind-killer" --kind note

# View your complete listening roadmap & Whispersync progress across a book series
audible-mcp series B005NAU0G0

# Download unencrypted companion PDF or cover artwork
audible-mcp download-pdf B002V5BI6O -o guide.pdf
audible-mcp download-cover B002V5BI6O -o cover.jpg

# Download an owned audiobook, decrypt it, and convert to MP3 (or m4b/m4a/flac/wav/ogg/opus)
# Requires ffmpeg with the aax demuxer (or AUDIBLE_FFMPEG / UNSEAL_FFMPEG). Personal archiving only.
audible-mcp download-audio B002V5BI6O -o book.mp3 --format mp3 --bitrate 128k
audible-mcp download-audio B002V5BI6O -o book.m4b --format m4b --drm-type auto

# Create or delete bookmarks, notes, and clips in Audible Sidecar
audible-mcp bookmark-add B002V5BI6O --hms 12:34 --kind note --text "Great quote"
audible-mcp bookmark-delete B002V5BI6O --hms 12:34 --kind note

# Play a local DRM-free audio file (.mp3/.m4a/.m4b/.flac/.wav/.ogg) with automatic Whispersync
audible-mcp play ./my-book.m4b --asin B002V5BI6O --speed 1.25
```

### 4. Configure Your MCP Client (Stdio)

Add to Claude Desktop, Cursor, or any MCP host:

```json
{
  "mcpServers": {
    "audible": {
      "command": "/path/to/audible-mcp",
      "args": ["serve", "--transport", "stdio"]
    }
  }
}
```

Enable lazy tool loading (3 meta-tools instead of 63 full schemas):

```json
{
  "mcpServers": {
    "audible": {
      "command": "/path/to/audible-mcp",
      "args": ["serve", "--transport", "stdio", "--lazy"]
    }
  }
}
```

### 5. Streamable HTTP Mode

```bash
audible-mcp serve --transport http --host 127.0.0.1 --port 8000 --lazy
# MCP endpoint:    http://127.0.0.1:8000/mcp
# Health endpoint: http://127.0.0.1:8000/health
```

Optional API key / Bearer authentication for HTTP mode (accepts either `Authorization: Bearer <key>` or `X-API-Key: <key>`):

```bash
MCP_API_KEY=my-secret-token audible-mcp serve --transport http --port 8000
# or via CLI flag:
audible-mcp serve --transport http --port 8000 --api-key my-secret-token
```

### 6. Proxy Support (HTTP / HTTPS / SOCKS4 / SOCKS5)

All native modes (CLI, MCP stdio, Streamable HTTP, Docker, and Apple Container) support outbound HTTP, HTTPS, SOCKS4, SOCKS4a, SOCKS5, and SOCKS5h proxies (with optional `user:pass@` credentials):

```bash
# CLI flags (override all proxy environment variables)
audible-mcp --proxy socks5h://127.0.0.1:1080 --no-proxy "localhost,127.0.0.1" doctor --verify-api
audible-mcp --proxy http://user:pass@proxy.example:8080 serve --transport http --port 8000

# Environment variables (MCP_PROXY overrides scheme-specific vars)
MCP_PROXY=socks5h://127.0.0.1:1080 audible-mcp serve --transport stdio
HTTPS_PROXY=http://proxy.example:8080 NO_PROXY=localhost audible-mcp doctor --verify-api
```

Precedence:
1. `--proxy` / `--no-proxy` CLI flags (highest priority)
2. `MCP_PROXY` (routes all schemes)
3. Standard env vars: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `SOCKS_PROXY`, `NO_PROXY` (uppercase checked before lowercase)

If both `--proxy` and any proxy environment variable are set (or both `--no-proxy` and `NO_PROXY`/`no_proxy` are set), a redacted warning is printed to `stderr` (never `stdout`, preserving MCP stdio JSON-RPC framing) listing the overridden variable names without exposing credentials.

### 7. Docker & Apple Container (Multi-Arch OCI)

The included `Dockerfile` builds a headless multi-arch (`linux/amd64`, `linux/arm64`) OCI image compatible with both Docker and Apple Container (`container`):

```bash
# Docker — build and run Streamable HTTP MCP server
docker build -t audible-mcp .
docker run --rm -p 8000:8000 \
  -e MCP_API_KEY=my-secret-token \
  -e MCP_PROXY=http://host.docker.internal:8080 \
  -v "$HOME/.audible:/home/audible/.audible:ro" \
  audible-mcp

# Docker — run CLI or stdio MCP
docker run --rm -v "$HOME/.audible:/home/audible/.audible:ro" audible-mcp doctor
docker run -i --rm -v "$HOME/.audible:/home/audible/.audible:ro" audible-mcp serve --transport stdio

# Apple Container (macOS) — build and run Streamable HTTP MCP server
container build --tag audible-mcp .
container run --rm -p 8000:8000 \
  -e MCP_API_KEY=my-secret-token \
  -v "$HOME/.audible:/home/audible/.audible:ro" \
  audible-mcp
```

### Browse, edit and download with MCP

For hosted edits and downloads connect to `/mcp?mode=standard` or `/mcp?mode=lazy`. The default hosted Code Mode only allows reads. Use `list_profiles` to get account names.

| MCP tool | Example arguments | Result |
|---|---|---|
| `get_library` | `{"profiles":["us","uk"],"query":"B002V5BI6O","refresh":true}` | One page per profile in `libraries`. Up to six accounts. Each counts as a read in Code Mode. Use `profile` for a single page. |
| `edit_books` | `{"profile":"uk","action":"mark_finished","asins":["B002V5BI6O"]}` | Per-book outcomes for up to 20 distinct ASINs. Also supports `mark_unfinished`, `add_to_wishlist` and `remove_from_wishlist`. Check individual results before retrying. |
| `download_book` | `{"profile":"uk","asin":"B002V5BI6O","quality":"High"}` | A private temporary `download_url` for the protected audio when Audible grants access. Choose High or Normal. |

Keep the link private. Request a fresh link if it expires. The native MCP also accepts `output_path` to save directly on the server (8 GiB maximum, no overwrite, HTTP requires an allowed directory). The hosted MCP cannot write to your device. The audio retains Audible protection and requires compatible playback.

For native clients with ffmpeg, call `download_audiobook` (or CLI `download-audio`) to decrypt and convert an owned title directly to MP3, M4B, M4A, FLAC, WAV, OGG, or OPUS.

### Hosted Code Mode

The Cloudflare Worker defaults to two tools. Call `search` with a keyword such as `library` to get up to five ranked signatures. Pass the returned `cursor` with the same query for more. Call `execute` with an async JavaScript function body as `code`. Return JSON and select only the fields needed. For example, count in-progress books across linked profiles in one call.

```js
const { profiles } = await audible.list_profiles();
return Promise.all(profiles.map(async ({ name }) => {
  const page = await audible.get_library({
    profile: name, status: "in_progress", limit: 1
  });
  return { profile: name, count: page.total_matching };
}));
```

For individual titles use `page.items.map(({ asin, title }) => ({ asin, title }))`. Use `offset` and `limit` for subsequent library reads. Catalog searches support `fields`, `limit` and `cursor`. For example, pass `{"keywords":"space adventure","fields":["asin","title","sample_url"],"limit":5}` to `search_catalog` to include HTTPS audio preview links when Audible makes them available. Compact results omit preview links. Results only cover the upstream pages requested.

- A fresh Dynamic Worker has no outbound network or credentials. The host grants selected read operations only. Use up to 12 reads per JSON-RPC request, including batches. Each execution allows 100 ms CPU and a 20 second response deadline. Limit code to 16,384 characters and returned JSON to 512 KiB.
- `maxTokens` defaults to 4,096 (256–8,192). The Worker uses UTF-8 bytes as a conservative upper bound for byte-level tokenizers on the JSON payload. Client wrapping costs extra. Oversized arrays return a page, `ref` and `cursor`. Send those two values to `execute` without code for the next page.
- Set `save: true` to keep even small results. Oversized results are saved automatically. References use encrypted KV storage for five minutes, scoped to the signed-in identity and authorized profiles. Pass `ref` with new code like `return previous.length` to reuse the original result. A single oversized object requires selecting fields from `previous`.
- For clients without JavaScript support or for account edits, use `/mcp?mode=lazy` (three discovery tools) or `/mcp?mode=standard` (full schemas). Reconnect to refresh cached discovery. The query overrides the Worker default `AUDIBLE_MCP_MODE` (code, lazy or standard), which takes precedence over the legacy `AUDIBLE_MCP_LAZY` flag. Local Rust transports keep their existing modes. Spending stays disabled.
- Self-hosted Code Mode needs the Worker Loader binding in the supplied Wrangler configuration. CI measures serialized discovery with o200k_base and runs a real local Dynamic Worker with simulated Audible data.

### Environment Variables

- `AUDIBLE_PROFILE`: Pick a specific profile from `~/.audible/config.toml` (defaults to `primary_profile`)
- `AUDIBLE_AUTH_JSON`: Inline Audible auth JSON (or base64-encoded JSON/encrypted payload) for serverless / Workers deployments
- `AUDIBLE_AUTH_FILE`: Direct path to an Audible auth file (bypasses `config.toml`)
- `AUDIBLE_AUTH_PASSWORD`: Password if your auth file is AES-256-CBC encrypted (`json` or `bytes`)
- `AUDIBLE_LOCALE`: Fallback marketplace for credentials without a configured profile country (`us`, `uk`, `de`, `fr`, `ca`, `it`, `au`, `in`, `jp`, `es`, `br`)
- `AUDIBLE_CONFIG_DIR`: Override config directory (default `~/.audible`)
- `AUDIBLE_MCP_LAZY`: Set to `1` / `true` to enable lazy tool-loading mode
- `MCP_API_KEY`: Require `Authorization: Bearer <key>` or `X-API-Key: <key>` on HTTP `/mcp` requests (also supports legacy `AUDIBLE_MCP_AUTH_TOKEN`)
- `MCP_PROXY`: Outbound proxy URL for all schemes (`http://`, `https://`, `socks4://`, `socks4a://`, `socks5://`, `socks5h://`)
- `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `SOCKS_PROXY` / `NO_PROXY`: Standard proxy environment variables (case-insensitive)
- `MCP_PROXY_INSECURE`: Set to `1` / `true` / `yes` to skip TLS verification when using an intercepting proxy
- `AUDIBLE_FFMPEG` / `UNSEAL_FFMPEG`: Path to the ffmpeg executable used by `download_audiobook` / `download-audio` (default: `ffmpeg` on `PATH`)

## Purchasing Safety

The MCP exposes no purchase, credit redemption, subscription or billing mutation tools. It can still read credits and order history. The raw tool accepts only selected GET endpoints and query fields. It rejects request bodies, embedded queries, method overrides and unlisted routes.

Paid library additions, raw mutations and their runtime opt-in are compiled out of standard builds. Library developers must explicitly compile with `--features purchasing` **and** call `.with_purchasing_enabled(true)` on their own client. The feature does not add MCP purchase tools. Release binaries and the Worker omit it.

## Multiple Audible accounts

On the Worker, open `/connect` and choose the marketplace for each Audible login. The profile name defaults to the marketplace code. Use a unique name such as `family-us` for a second US account. Existing links keep their original marketplace and become the default. Select **Make default** to change it. Choose another default before removing a primary profile if others remain.

Use `list_profiles` or `audible://profiles` to see profile names, countries and the default. For example, call `get_library` with `{"profile":"uk"}` for the UK library or `{"profile":"us"}` for the US library. In lazy mode, put `profile` inside the tool's `arguments`. Calls without a profile and book or series resources use the default. Unknown profiles are rejected. Older MCP authorizations keep access only to the original account. Reauthorize the client to approve access to all current and future profiles.

For the local server, run `audible-mcp auth --locale us --profile us` and `audible-mcp auth --locale uk --profile uk`. The most recent login becomes primary. Named profiles use their configured country.

## Cloudflare Workers and Google OAuth

The Worker runs Rust WASM and uses one SQLite-backed Durable Object per identity for encrypted profile storage. OAuth grants remain in OAUTH_KV.

1. Create a Google OAuth web client for this deployment and register the exact redirect URI below. Request only OpenID, email and profile access.
   `https://<your-worker>.workers.dev/callback`
2. Configure Worker secrets in `cloudflare/`:

```bash
cd cloudflare
npx wrangler secret put GOOGLE_CLIENT_ID
npx wrangler secret put GOOGLE_CLIENT_SECRET
# One verified Google email address permitted to sign in
npx wrangler secret put GOOGLE_ALLOWED_EMAIL
openssl rand -hex 32 | npx wrangler secret put COOKIE_ENCRYPTION_KEY
# Optional shared account only. Omit for per-user sign-in.
# npx wrangler secret put AUDIBLE_AUTH_JSON < ~/.audible/audible.json
# Optional if AUDIBLE_AUTH_JSON is encrypted:
# npx wrangler secret put AUDIBLE_AUTH_PASSWORD
```

3. Build WASM and deploy:

```bash
cd cloudflare
npm install
npm run build:wasm
npm run deploy
```

4. Visit `/connect` on the Worker and authenticate with Google. Choose your Audible marketplace and open Amazon in a new tab. **“Page Not Found” is expected after Amazon sign-in.** The page may also be blank. Copy the complete final Amazon `/ap/maplanding` URL into the protected form within ten minutes. Treat the URL as a secret. Never paste it in chat.
5. Add the Worker’s `/mcp` URL to your MCP client, sign in with the same Google identity and approve the displayed client and redirect address. You can also link Audible during client authorization.

The first profile edit moves the existing encrypted single-account record from OAUTH_KV into the profile store. Keep COOKIE_ENCRYPTION_KEY stable and use a separate namespace for each deployment. Changing that key requires relinking. Visit `/connect` to disconnect. Disconnecting removes the Worker’s copy. Revoke the device separately in Amazon settings. If you configure AUDIBLE_AUTH_JSON, every approved user can use that shared account.

Keep each deployment’s identity provider separate. Google mode rejects legacy Access grants. If you manage a separate Access deployment, set AUTH_PROVIDER to `access` and configure ACCESS_CLIENT_ID, ACCESS_CLIENT_SECRET, ACCESS_AUTHORIZATION_URL, ACCESS_TOKEN_URL and ACCESS_JWKS_URL for its own tenant. Never reuse another product’s OAuth credentials.

## Release archives

Tag builds publish Windows and Linux archives with SHA256SUMS.txt. The Mac jobs run independently and append both architectures with SHA256SUMS-macOS.txt when available. A manual run on a branch builds artifacts without publishing.

## Available MCP Tools (63)

Every tool includes MCP `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) so MCP hosts can enforce read-only / confirmation policies accurately.

| Category | Tools |
|---|---|
| **Whispersync & Cross-App Sync** | `get_whispersync_position`, `sync_whispersync_position`, `get_all_whispersync_positions`, `update_last_position`, `get_last_positions` |
| **Local DRM-Free Audio Player** | `player_play`, `player_pause`, `player_resume`, `player_stop`, `player_seek`, `player_set_speed`, `player_set_volume`, `player_status` |
| **Library, Bookmarks & Downloads** | `get_library`, `edit_books`, `download_book`, `download_audiobook`, `remove_from_library`, `get_book_details`, `get_book_chapters`, `get_book_annotations`, `search_annotations`, `create_book_annotation`, `delete_book_annotation`, `export_annotations_markdown`, `get_podcast_episodes`, `get_companion_pdf`, `download_companion_pdf`, `download_cover`, `get_content_license`, `get_activation_bytes`, `mark_book_finished` |
| **Listening History & Stats** | `get_listening_history`, `get_listening_stats`, `get_badges` |
| **Catalog, Series & Discovery** | `search_catalog`, `get_catalog_product`, `get_series_books`, `get_series_progress`, `get_bestsellers`, `get_new_releases`, `get_similar_books`, `get_recommendations`, `get_product_reviews`, `get_categories` |
| **Wishlist** | `get_wishlist`, `add_to_wishlist`, `remove_from_wishlist` |
| **Collections (Shelves)** | `list_collections`, `get_collection_items`, `create_collection`, `update_collection`, `delete_collection`, `add_to_collection`, `remove_from_collection` |
| **Account, Auth & Raw API (Read-Only)** | `list_profiles`, `get_account_info`, `get_credits`, `get_orders`, `get_membership_info`, `get_user_profile`, `refresh_auth_tokens`, `audible_api_request` |

When `--lazy` is enabled, `tools/list` exposes `search_tools`, `describe_tool`, and `call_tool` to discover and invoke any of the 63 tools above.

`download_audiobook` is native-only and requires `ffmpeg` with the `aax` demuxer (override with `AUDIBLE_FFMPEG` or `UNSEAL_FFMPEG`). It requests a download license, decrypts the ADRM/AAXC voucher with the registered device key (or uses activation bytes for legacy MPEG/AAX), streams the payload to a temporary file, removes protection, converts to MP3/M4B/M4A/FLAC/WAV/OGG/OPUS, deletes the temporary encrypted payload, and never overwrites an existing output file or returns key material. Use it only for personal archiving of titles you own.

## MCP Resources, Templates & Prompts

### Static Resources (3)
- `audible://profiles` — Configured Audible profiles, auth file formats, and environment status (no secrets)
- `audible://library/summary` — Total, finished, in-progress, and unstarted book counts
- `audible://whispersync` — Current Whispersync playback locations for in-progress books

### Resource Templates (5)
- `audible://book/{asin}` (`application/json`) — Full book metadata (library or catalog), including chapters and annotations if owned
- `audible://book/{asin}/chapters` (`application/json`) — Chapter list, start offsets, durations, ACR, and last listening position
- `audible://book/{asin}/annotations` (`application/json`) — Bookmarks, notes, clips, and Sidecar playback position
- `audible://book/{asin}/notes.md` (`text/markdown`) — Formatted Markdown export of bookmarks, notes, and clips with chapter context
- `audible://series/{asin}/progress` (`application/json`) — Series books in reading order cross-referenced with your library and Whispersync progress

### Built-in Prompts (4)
- `continue_listening` (`profile?`) — Summarize in-progress books with Whispersync timestamps and remaining runtime
- `study_notes` (`asin`, `focus?`, `profile?`) — Synthesize a book's bookmarks, notes, clips, and chapters into structured study notes
- `series_roadmap` (`series_asin`, `profile?`) — Build a complete reading-order roadmap showing finished, in-progress, unstarted, and missing books
- `next_listen` (`mood?`, `profile?`) — Recommend the best next audiobook from your backlog, active series, and recommendations

## Development & Tests

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## License

MIT

## Compact MCP responses

`search_catalog` support `compact: true` for summary fields or `fields` for an explicit list of top-level item keys. Explicit fields take precedence. Successful responses expose the same JSON as text and `structuredContent`.

Search accepts `limit` and `cursor`. Reuse `next_cursor` from the previous response with the same search parameters. Results can change between requests. The cursor is a zero-based page token. Keep the same limit across pages. The new limit and cursor options override num_results and page. Use the full catalog when connecting to BeaconGW.
