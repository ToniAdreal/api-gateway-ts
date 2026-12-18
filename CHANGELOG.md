# Changelog

## 0.1.0

- Initial release: route-table reverse-proxy core with longest-prefix matching and per-route method allowlists.
- API-key auth with SHA-256 hashed storage, constant-time comparison, and per-key route permissions.
- Token-bucket rate limiting per key+route with fake-clock-testable refill math and `Retry-After` on 429.
- Usage metering: per-key counters plus a JSONL usage log, queryable through admin endpoints.
- Abuse detection: burst-rate and upstream-error-rate heuristics trigger temporary key bans with reason codes and automatic unban.
- Admin endpoints (separate admin key): create/revoke keys, query usage, list and lift bans.
- Node `http` server adapter, scripted demo (`npm run demo`), and 29 tests.
