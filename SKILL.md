---
name: audible-mcp
description: Pure-Rust Audible CLI and MCP server for library management, Whispersync playback syncing, bookmark/note export, companion PDF/cover downloads, owned audiobook decrypt/MP3 conversion, and local DRM-free audio playback. Use when the user asks about their Audible library, listening progress, Whispersync positions, bookmarks/notes, wishlist, collections, or catalog search.
license: MIT
---

# audible-mcp

`audible-mcp` is a pure-Rust CLI and Model Context Protocol (MCP) server for Audible. It supports `audible-cli`-compatible profiles and encrypted auth files, stdio and Streamable HTTP transports, lazy tool discovery, outbound proxies, Docker/Apple Container, and Cloudflare Workers (WASM).

## Install

Build or install the binary from source:

```bash
cargo install --git https://github.com/hongkongkiwi-ai-lab/audible-mcp
# or from a local checkout:
cargo build --release
# binary at ./target/release/audible-mcp
```

## Authentication & Environment Variables

`audible-mcp` automatically reads existing `audible-cli` profiles from `~/.audible/config.toml`. To sign in directly using OAuth PKCE:

```bash
audible-mcp auth --locale us --profile default
# Optional AES-256-CBC encrypted auth file (json or bytes format):
audible-mcp auth --locale us --profile default --encrypt --format json
audible-mcp doctor --verify-api
```

Key environment variables:

| Variable | Purpose |
|---|---|
| `AUDIBLE_PROFILE` | Profile name from `~/.audible/config.toml` (defaults to `primary_profile`) |
| `AUDIBLE_AUTH_FILE` | Direct path to an Audible auth file (bypasses `config.toml`) |
| `AUDIBLE_AUTH_JSON` | Inline auth JSON or base64 payload (for containers / Cloudflare Workers) |
| `AUDIBLE_AUTH_PASSWORD` | Decryption password for encrypted (`json` or `bytes`) auth files |
| `AUDIBLE_LOCALE` | Fallback marketplace (`us`, `uk`, `de`, `fr`, `ca`, `it`, `au`, `in`, `jp`, `es`, `br`) |
| `AUDIBLE_CONFIG_DIR` | Override config directory (default `~/.audible`) |
| `AUDIBLE_MCP_LAZY` | Set `1` / `true` to expose only 3 lazy meta-tools (`search_tools`, `describe_tool`, `call_tool`) |
| `MCP_API_KEY` | Require `Authorization: Bearer <key>` or `X-API-Key: <key>` on HTTP `/mcp` (legacy alias: `AUDIBLE_MCP_AUTH_TOKEN`) |
| `MCP_PROXY` | Outbound proxy URL for all schemes (`http://`, `https://`, `socks4://`, `socks4a://`, `socks5://`, `socks5h://`) |
| `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `SOCKS_PROXY` / `NO_PROXY` | Standard proxy variables (overridden by `--proxy` / `--no-proxy` flags and `MCP_PROXY`) |
| `MCP_PROXY_INSECURE` | Set `1` / `true` to skip TLS verification for intercepting proxies |
| `AUDIBLE_FFMPEG` / `UNSEAL_FFMPEG` | Path to ffmpeg with the `aax` demuxer for `download_audiobook` / `download-audio` (defaults to `ffmpeg` on `PATH`) |

## CLI Usage

Global flags on any command: `--proxy <URL>`, `--no-proxy <LIST>`.

```bash
# Auth & profile management
audible-mcp auth --locale us --profile default
audible-mcp doctor --verify-api
audible-mcp encrypt ~/.audible/default.json --format json
audible-mcp decrypt ~/.audible/default.json
audible-mcp logout --profile default --purge   # alias for deregister

# Whispersync positions & series progress
audible-mcp sync B002V5BI6O
audible-mcp sync B002V5BI6O --hms 1:23:45 --strategy furthest
audible-mcp sync B002V5BI6O --chapter 4 --chapter-offset-hms 05:30
audible-mcp sync --all --status in_progress --limit 100
audible-mcp series B005NAU0G0

# Bookmarks, notes, clips & non-DRM assets
audible-mcp export-notes B002V5BI6O -o notes.md
audible-mcp search-notes "habit" --status started
audible-mcp bookmark-add B002V5BI6O --hms 12:34 --kind note --text "Key passage"
audible-mcp bookmark-delete B002V5BI6O --hms 12:34 --kind note
audible-mcp download-pdf B002V5BI6O -o guide.pdf
audible-mcp download-cover B002V5BI6O -o cover.jpg

# Download an owned audiobook, decrypt it, and convert to MP3/M4B/M4A/FLAC/WAV/OGG/OPUS with ffmpeg
audible-mcp download-audio B002V5BI6O -o book.mp3 --format mp3 --bitrate 128k

# Local DRM-free audio playback (.mp3, .m4a, .m4b, .flac, .wav, .ogg) with Whispersync
audible-mcp play ./book.m4b --asin B002V5BI6O --speed 1.25
```

## MCP Server Setup

### Stdio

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

Remove `--lazy` to expose all 63 tools directly instead of the 3 lazy discovery meta-tools (`search_tools`, `describe_tool`, `call_tool`).

### Streamable HTTP

```bash
MCP_API_KEY=my-secret-token audible-mcp serve --transport http --host 127.0.0.1 --port 8000 --lazy
# MCP endpoint:    http://127.0.0.1:8000/mcp
# Health endpoint: http://127.0.0.1:8000/health
```

### Cloudflare Workers

Deploy the WASM Worker from `cloudflare/` protected by Cloudflare Access OAuth (`npm install && npm run build:wasm && npm run deploy` after setting `AUDIBLE_AUTH_JSON` and Access secrets via `wrangler secret put`).

### MCP Tools, Resources & Prompts

Hosted Cloudflare clients see `search` and `execute` by default. Search for a read signature, then pass an async JS body such as `return (await audible.list_profiles()).profiles` in `code`. Filter and project inside the sandbox. Reuse an encrypted five-minute `ref` with `previous` or page with `ref` and `cursor`. Use at most 12 reads per request. For edits reconnect with `?mode=lazy` or `?mode=standard`.

For cross-account searches pass `profiles` to `get_library`. For edits and downloads use standard or lazy MCP. Check each `edit_books` result. Treat `download_book` URLs as private and temporary. Audio retains Audible protection.

63 tools (all annotated with MCP `ToolAnnotations`: `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) across:
- **Whispersync**: `get_whispersync_position`, `sync_whispersync_position`, `get_all_whispersync_positions`, `update_last_position`, `get_last_positions`
- **Local Audio Player**: `player_play`, `player_pause`, `player_resume`, `player_stop`, `player_seek`, `player_set_speed`, `player_set_volume`, `player_status`
- **Library, Annotations & Assets**: `get_library`, `edit_books`, `download_book`, `download_audiobook`, `remove_from_library`, `get_book_details`, `get_book_chapters`, `get_book_annotations`, `search_annotations`, `create_book_annotation`, `delete_book_annotation`, `export_annotations_markdown`, `get_podcast_episodes`, `get_companion_pdf`, `download_companion_pdf`, `download_cover`, `get_content_license`, `get_activation_bytes`, `mark_book_finished`
- **History & Stats**: `get_listening_history`, `get_listening_stats`, `get_badges`
- **Catalog, Series & Discovery**: `search_catalog`, `get_catalog_product`, `get_series_books`, `get_series_progress`, `get_bestsellers`, `get_new_releases`, `get_similar_books`, `get_recommendations`, `get_product_reviews`, `get_categories`
- **Wishlist & Collections**: `get_wishlist`, `add_to_wishlist`, `remove_from_wishlist`, `list_collections`, `get_collection_items`, `create_collection`, `update_collection`, `delete_collection`, `add_to_collection`, `remove_from_collection`
- **Account & Read-Only Raw API**: `list_profiles`, `get_account_info`, `get_credits`, `get_orders`, `get_membership_info`, `get_user_profile`, `refresh_auth_tokens`, `audible_api_request`

Static resources: `audible://profiles`, `audible://library/summary`, `audible://whispersync`.

Resource templates: `audible://book/{asin}`, `audible://book/{asin}/chapters`, `audible://book/{asin}/annotations`, `audible://book/{asin}/notes.md`, `audible://series/{asin}/progress`.

Prompts: `continue_listening`, `study_notes`, `series_roadmap`, `next_listen`.

## Choosing an account

Use `list_profiles` to identify the appropriate account and marketplace. Pass its name in `profile` for account-specific tools. Confirm the intended account before making changes if ambiguous. On the Worker, link additional accounts at `/connect`. Amazon’s “Page Not Found” landing page is expected. Paste the full address only in the protected form.

## Cautions

- Purchasing and credit-redemption tools are intentionally excluded from the MCP server, and `audible_api_request` is restricted to allowlisted `GET` requests. Standard builds exclude paid operations at compile time.
- Never log or expose auth files, `AUDIBLE_AUTH_JSON`, or `AUDIBLE_AUTH_PASSWORD`. `download_audiobook` is native-only, never returns license key/IV material, never overwrites existing files, and must be used only for personal archiving of titles you own.
- Logs and proxy override warnings go to `stderr` so `stdout` stays clean for stdio JSON-RPC framing.
