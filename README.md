# audible-mcp

A **100% pure-Rust** Model Context Protocol (MCP) server and client library for [Audible](https://www.audible.com) — zero Python runtime required.

Implements Audible's internal API, RSA-SHA256 ADP request signing, OAuth PKCE browser login, device registration/deregistration, and `audible-cli`-compatible AES-256-CBC auth file encryption/decryption natively in Rust using [`rmcp`](https://crates.io/crates/rmcp).

## Features

- **26 MCP Tools** covering library browsing/filtering, book metadata, chapters, FionaCDE Sidecar bookmarks/notes/clips, listening history, batched playback positions, listening time stats, achievement badges, catalog search, similar books, recommendations, reviews, categories, wishlist, collections/shelves, account info, and a raw signed API escape hatch.
- **2 MCP Resources**: `audible://profiles` and `audible://library/summary`.
- **Drop-in `audible-cli` compatibility**: reads existing `~/.audible/config.toml` profiles and both plaintext & AES-256-CBC encrypted auth JSON files, or lets you log in natively with `audible-mcp auth`.
- **Stdio & Streamable HTTP** MCP transports.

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
audible-mcp auth --locale us --profile default
```

Verify your setup:

```bash
audible-mcp doctor --verify-api
```

### 2. Configure Your MCP Client

Add to Claude Desktop, Cursor, T3 Code, or any MCP host:

```json
{
  "mcpServers": {
    "audible": {
      "command": "/path/to/audible-mcp",
      "args": ["serve"]
    }
  }
}
```

Optional environment variables:
- `AUDIBLE_PROFILE`: Pick a specific profile from `~/.audible/config.toml` (defaults to `primary_profile`)
- `AUDIBLE_AUTH_FILE`: Direct path to an Audible auth JSON file (bypasses `config.toml`)
- `AUDIBLE_AUTH_PASSWORD`: Password if your auth file is AES-256-CBC encrypted
- `AUDIBLE_LOCALE`: Override marketplace country code (`us`, `uk`, `de`, `fr`, `ca`, `it`, `au`, `in`, `jp`, `es`, `br`)
- `AUDIBLE_CONFIG_DIR`: Override config directory (default `~/.audible`)

### Streamable HTTP Mode

```bash
audible-mcp serve --transport streamable-http --host 127.0.0.1 --port 8000
# MCP endpoint available at http://127.0.0.1:8000/mcp
```

## Available MCP Tools (26)

| Category | Tools |
|---|---|
| **Library & Books** | `get_library`, `get_book_details`, `get_book_chapters`, `get_book_annotations`, `mark_book_finished`, `update_last_position` |
| **Listening History & Stats** | `get_listening_history`, `get_last_positions`, `get_listening_stats`, `get_badges` |
| **Catalog & Discovery** | `search_catalog`, `get_similar_books`, `get_recommendations`, `get_product_reviews`, `get_categories` |
| **Wishlist** | `get_wishlist`, `add_to_wishlist`, `remove_from_wishlist` |
| **Collections (Shelves)** | `list_collections`, `get_collection_items`, `create_collection`, `add_to_collection`, `remove_from_collection` |
| **Account & Raw API** | `list_profiles`, `get_account_info`, `audible_api_request` |

## MCP Resources (2)

- `audible://profiles` — Configured Audible profiles and auth environment status (no secrets)
- `audible://library/summary` — Total, finished, in-progress, and unstarted book counts

## Development & Tests

```bash
cargo test
```

## License

MIT
