# Durable mobile standalone Docker acceptance — verified synthetic only

**Tested runtime source:** [041a6a1e9bd6cdf2fb0fa39d346dd8164e25a7ba](https://github.com/Ren12581/remote-mcp-server-authless/tree/041a6a1e9bd6cdf2fb0fa39d346dd8164e25a7ba), branch qa/yuejing-mobile-durable-20270101.  
**Actual CI:** [53078451556](https://github.com/Ren12581/remote-mcp-server-authless/actions/runs/53078451556), job 164362240858. UTC 2027-01-01 02:51–02:52, completed success.  
**38 actual logged PASS checks**, same fixture/expectations as first failed run. The first run [53078007847](https://github.com/Ren12581/remote-mcp-server-authless/actions/runs/53078007847) built a real image but failed launch at proven env/setpriv ordering; exact minimal source correction separately recorded in QA-STARTUP-CORRECTION.md. This was the one approved targeted re-run. No third run or retry.

## Actual image and resource observations
- Docker image inspect .Size: 71,466,610 bytes (local image metric, not APK or network transfer).
- Exported image manifest SHA256 7f6958563d6d41c29a689ae5672f1fed497c37684b2b514229f4ecd1713b8cd6.
- Image config SHA256 eb3a207a205c5f9d7d1a6d9ea546e1649daf49055defb7401969e03ceb6d159e.
- Genuine binary and pinned runtime dependencies were inspected from the image. Test mock was not in the production image.
- Runtime test cgroup limit 512MiB RAM, 512MiB memory+swap and 0.15 CPU. Synthetic post-operation snapshots were 56.16MiB/0.12% and 56.69MiB/0.14% CPU. They are not production peak estimates or a guarantee for Render.
- Real PostgreSQL17-alpine fixture required verified TLS. Independent owner created schema and initialized the row exactly once before runtime. Runtime NOINHERIT and no INSERT/DDL/DELETE. Replaced app container truly deleted its original filesystem and re-used only independent encrypted database state.
- The synthetic login and metadata subprocess checked both its own environment and every readable permitted /proc environment for runtime/init DB URL, AES key and owner password variable names; any exposure would fail the mock. Actual fixture passed all metadata operations. Guard and gateway were observed at distinct OS UID 10002/10001, direct children of root supervisor PID1; no long-lived nonroot secret-bearing shell. Root supervisor uses clean env for guard/nginx; privileged initial owner DSN not configured in runtime.
- No credentials were published. All testing was synthetic, no real upstream account, no production OAuth, no external production database, no Render deployment, no registry push and no APK signing.

## Logged checks
1. production image includes actual upstream binary and dependencies, no QA mock path
2. normal server refuses missing database row
3. explicit once-only owner initialization over verified TLS, runtime INSERT/DDL/DELETE always denied
4. guard and durable gateway distinct OS identities, direct root-supervised Python processes
5. new standalone health
6. old root/download namespaces absent
7. actual mobile discovery exact
8. anonymous MCP denied
9. served assetlinks fixed signed package
10. loopback DCR rejected
11. exact public DCR
12. spoofed owner cannot authorize
13. owner browser authorization
14. callback exact state and issuer
15. PKCE token exchange
16. actual tools restricted
17. synthetic search result projected
18. synthetic detail
19. download rejected
20. new standalone health
21. old root/download namespaces absent
22. actual mobile discovery exact
23. anonymous MCP denied
24. served assetlinks fixed signed package
25. actual tools restricted
26. synthetic search result projected
27. synthetic detail
28. download rejected
29. previous access grant survives truly replaced container
30. persisted refresh accepted after replacement
31. rotating refresh
32. actual tools restricted
33. synthetic search result projected
34. synthetic detail
35. download rejected
36. previous refresh cannot be replayed
37. one encrypted state row advanced under runtime least privilege
38. durable standalone container replacement + verified TLS DB + synthetic metadata end-to-end

## Boundary and deployment decision
This is actual dedicated Docker + Nginx + OAuth + TLS Postgres + protected mock metadata end-to-end verification, not a real Z-Library account/production or true Android App Link test. Retain existing ChatGPT/Render root issuer, session and token file untouched. The independent mobile service may only be created after explicit owner approval; its exact new host, independently entered legitimate upstream account and independent minimal TLS persistent database/key must be supplied securely, owner initialization must be explicit once, and the real signed Android App Link must be verified before releasing an enabled APK. A browser authorization only grants metadata access here; no copyrighted download/online reading capability is provided. Default Android host remains disabled until configured with the actual approved domain.
