# Local scoped OAuth protocol acceptance — synthetic data only

## Provenance
- Scope: candidate commit `812006d5240ce989f53ca33fc39a52aa89c6cea7` only; no deployment or production mutation.
- mcp-stdio package installed from PyPI, actual version 0.46.11.
- Nginx executable extracted from official Debian 13 package nginx 1.26.3-3+deb13u12, without installing system packages.
- Actual candidate oauth_guard.py, metadata_proxy.py, nginx-mobile.conf, nginx-mobile-http.conf; root nginx.conf.template kept semantically unchanged.
- Local fixture changes: one fictional HTTPS issuer hostname (fixture.invalid), old gateway loopback port 18081, edge loopback port 18080, isolated temporary pid/temp/auth/assetlinks paths, distinct synthetic Basic accounts. No external listener. Requests are local cleartext HTTP with HTTPS issuer/forwarded-proto semantics; this is not a TLS or Android App Link verification. The fixture uses a synthetic stdio subprocess, not an account or Z-Library network call.
- Source IP rotates among loopback aliases for the protocol suite to avoid exhausting the real candidate rate limiter while probing many cases. This does not verify production rate-limit behaviour.

## Actual observed results
Nginx configuration check: syntax OK, configuration test successful.
Harness process exit: 0. Nginx actually used: true.

- Anonymous old and mobile MCP rejected HTTP 401.
- Exact root/mobile issuer+resource discovered; unrecognized mobile metadata paths and bare/unknown mobile namespace returned 404.
- Four bad DCR callbacks (loopback, trailing slash, query, foreign host), multiple callbacks, loopback authorization callback, duplicate state, and wrong PKCE verifier rejected.
- Exact DCR separate registration accepted both AS. Actual browser redirects matched callback, state and RFC9207 issuer. Owner Basic step protected. Forged mobile trusted header rejected, old Basic credentials rejected for mobile, wrong Host rejected.
- Actual separate PKCE access/refresh token exchanges succeeded. Old-issued bearer rejected by mobile 401 and mobile-issued bearer rejected by old 401.
- Separate MCP initialize/notifications; old fixture catalog retained all three tools; mobile list only search_books/get_book.
- Original synthetic fixture search+details returned data; unauthorized output field removed; download tool rejected before upstream.
- Immediate code replay denied and grant retained within upstream explicit grace window; refresh rotates; immediate old refresh replay denied. After >10 seconds, replay rejected and grant family revoked (rotated and prior bearer 401). Old MCP session still responded to ping.
- 16 synthetic tool calls across two concurrent gateway sessions, elapsed 0.026 s, observed peak summed process-tree RSS 76,596 KiB (74.8 MiB), sampled CPU 0.010 s. This is a small localhost Python fixture observation, not real Go backend memory, real service throughput, or 512 MB Render acceptance. RSS sums may double-count shared mapped pages.

## Remaining gates
No actual Z-Library authentication/search/account/credentials were used. No Render deployment, internet TLS, Android verified App Link, app install, production nginx authentication file provisioning, launcher UID/HOME filesystem isolation, real upstream process CPU/RSS, production user-driven revocation, durable token expiry across cold restarts, or old production session continuity asserted verified. No file download is offered. Actual deployment requires separate authorization and staging checks.

## Reproduction
`local_protocol_fixture.py` and `fake_stdio.py` are archived from the passed harness. Copy both into a fresh isolated temporary directory as `harness.py` and `fake.py`, copy pinned candidate oauth_guard.py, metadata_proxy.py, assetlinks.json there, install mcp-stdio==0.46.11 into `deps` (pip --target), and place the verified official Nginx binary as `nginx-bin`.
Prepare a temporary nginx.conf from root nginx.conf.template: remove the privileged user directive; set listen to 127.0.0.1:18080, old proxy port 18081, all pid and temp dirs under the test directory, and replace old htpasswd & books alias with synthetic local paths. Insert candidate nginx-mobile-http.conf in http{} and nginx-mobile.conf under server{}. Replace only the candidate pinned host with fixture.invalid, and replace mobile htpasswd and assetlinks path with their temporary values. Set separate synthetic Basic credentials fixture-owner/fixture-pass and old-fixture-owner/old-fixture-pass (test values only). Ensure neither 8101, 8102, 18080 nor 18081 is occupied before starting. Run `nginx-bin -t ...`, then `python3 harness.py` as nonroot. It generates new random tokens, terminates only its child process groups at the end, and does not print tokens. Require `NGINX actual True` to count the Nginx tests. Remove the temporary directory after testing.
