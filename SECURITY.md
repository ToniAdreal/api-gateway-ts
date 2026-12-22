# Security

This is a demo-grade, single-process API gateway. API keys are stored only as SHA-256 hashes and compared in constant time, and admin endpoints require a separate admin key. That is the auth *shape*, not a production auth story: there is no TLS termination, no key rotation workflow, no distributed rate-limit consistency, and all state (keys, buckets, bans, usage, tenant quota counters) lives in process memory and is lost on restart. Do not expose this gateway to untrusted networks with production keys or production upstreams.
