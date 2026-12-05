# Render Z-Library MCP adapter (isolated Git branch)

Upstream: https://github.com/heartleo/zlib at 802fdffdfbde3a1f2db748a7c17f8cb682af2978.
Uses the unmodified upstream Go CLI `zlib mcp`. Transport bridge: `mcp-stdio==0.46.11` (MIT) Streamable HTTP / stdio with embedded OAuth 2.1 Authorization Server.
A local nginx reverse proxy authenticates owner browsers on `/authorize` and strips untrusted identity headers. Only nginx is reachable from outside the container.

## Connection
- Render web service plan: **free**, runtime: **docker**, branch: `zlib-render-mcp`.
- MCP endpoint: `https://<your-render-hostname>/mcp`
- ChatGPT: Authentication **OAuth**. When prompted by the MCP server, sign in with your **MCP_ADMIN_USER** and **MCP_ADMIN_PASSWORD** stored as Render secret environment variables. These are *not* your GitHub or Z-Library credentials.
- The gateway allows `https://chatgpt.com/connector_platform_oauth_redirect` as a verified ChatGPT OAuth redirect. If ChatGPT supplies a different callback path (for instance a callback-ID-specific URI), add its exact verified redirect in gateway configuration; never use wildcards.
- `/health` responds without credentials for Render's health probes.
- The HTTP endpoint `/mcp` rejects unauthenticated calls.

## Render Environment
**Required**: `MCP_ADMIN_USER`, `MCP_ADMIN_PASSWORD`, and either `RENDER_EXTERNAL_HOSTNAME` (injected by Render) or `MCP_PUBLIC_URL`.
**For automatic Z-Library login on each cold start**: `ZLIB_DOMAIN`, `ZLIB_EMAIL`, `ZLIB_PASSWORD` — enter these directly on Render's secure environment-variables page (never through GitHub/chat). As an alternative set `ZLIB_SESSION_B64` to base64-encoded JSON from your existing zlib session.
**Optional WeRead recovery**: `ZLIB_WEREAD_B64`, base64 of the existing `weread.json` credentials. WeRead uses QR-device login and may require renewing its credentials; the CLI's `import_to_weread` tool remains exposed.
**No credentials are stored in the repo.** `session.json` and `weread.json` are placed only in the ephemeral service container.

## Important limitations
- Render free spins down after 15 minutes idle and discards files on cold starts and redeploys.
- Automatic Z-Library re-login uses password environment variables if configured. WeRead restoration reuses the supplied snapshot; updated WeRead refresh tokens do **not** persist back to Render. OAuth server tokens and client registrations are also ephemeral and OAuth may need reconnection after cold start. Durable state would require an external persistent secret/data store and an additional integration, not included here. **This configuration is not yet fully durable over sleep.**
- Downloads and metadata edits live under `/tmp/books` and disappear on cold starts. If a file was downloaded to `/tmp/books/filename.epub`, download it manually in a browser at `https://<host>/books/filename.epub` using the MCP owner account. Don't expose/copy files you aren't authorized to distribute.
- WeRead's unofficial API and Z-Library mirror availability may cause login/import to fail.
- This is a technical integration, not an endorsement of downloading copyrighted works without permission. Only use files you are authorized to access.

## Validation checklist
1. Verify /health HTTP 200; /mcp HTTP 401 without OAuth Bearer token.
2. Verify OAuth discovery, dynamic registration, and PKCE owner login; tools/list and the upstream 15 tools.
3. Check get_profile and search_books after signing in to Z-Library.
4. Verify startup recovery and the WeRead imported session if configured.
5. Connect ChatGPT and Dot using the same secure URL; validate each independently.

Do not claim success for tests not actually performed.
