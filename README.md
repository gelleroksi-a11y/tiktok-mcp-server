# TikTok MCP Server

A dependency-free [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) stdio server for the **TikTok Content Posting API**.

It connects a TikTok account to any MCP client (Claude, OpenClaw, or your own agent) and exposes tools to inspect the account, upload drafts, publish videos, check publish status and list videos.

## Features

- **Zero dependencies** — Python 3.8+ standard library only (`stdlib`)
- **OAuth 2.0 + PKCE** login flow with a local callback listener
- **Direct posting and draft upload** via the official TikTok Content Posting API
- **Automatic token refresh** (rotating refresh tokens are persisted)
- Config via environment variables or a local JSON file (no secrets in code)

## MCP tools

| Tool | What it does |
| --- | --- |
| `tiktok_account_info` | Info about the connected TikTok account and token expiry |
| `tiktok_creator_info` | Allowed privacy levels, duration limits, posting options |
| `tiktok_post_video` | Publish a local video (direct post) |
| `tiktok_upload_draft` | Upload a video to the TikTok inbox (drafts) |
| `tiktok_post_status` | Check publish status by `publish_id` |
| `tiktok_list_videos` | List public videos of the account |
| `tiktok_refresh_token` | Force an access-token refresh |

## Quick start

```bash
# 1) Save client_key / client_secret (from your TikTok for Developers app)
python3 tiktok_mcp.py --setup

# 2) Authorize: prints the OAuth URL and catches the callback on localhost
python3 tiktok_mcp.py --login

# 3) Check token state
python3 tiktok_mcp.py --status

# 4) Run as an MCP stdio server
python3 tiktok_mcp.py
```

### Configuration

State lives in `~/.openclaw/` by default (override with `TIKTOK_MCP_HOME`):

- `tiktok_mcp.json` — `client_key`, `client_secret`, `redirect_uri`, `scopes`
- `tiktok_tokens.json` — OAuth tokens (created by `--login`, chmod 600)

Environment overrides: `TIKTOK_CLIENT_KEY`, `TIKTOK_CLIENT_SECRET`, `TIKTOK_REDIRECT_URI`, `TIKTOK_SCOPES`, `TIKTOK_MCP_HOME`.

Default scopes: `user.info.basic,user.info.stats,video.publish,video.upload,video.list`.

Default redirect URI: `http://localhost:8888/callback` — add the same URI in your TikTok app's Login Kit settings.

### Example MCP client config

```json
{
  "mcpServers": {
    "tiktok": {
      "command": "python3",
      "args": ["/path/to/tiktok_mcp.py"],
      "env": {
        "TIKTOK_CLIENT_KEY": "your-client-key",
        "TIKTOK_CLIENT_SECRET": "your-client-secret"
      }
    }
  }
}
```

## Notes

- While a TikTok app is **unaudited**, direct posts are limited to `SELF_ONLY` visibility and are visible only to the account owner; draft uploads (`tiktok_upload_draft`) work without audit and the user publishes manually from the TikTok app.
- Public posting for other users requires passing TikTok's app audit.
- The video file is chunked automatically (5–64 MB chunks) for the upload.

## License

MIT — see [LICENSE](LICENSE).
