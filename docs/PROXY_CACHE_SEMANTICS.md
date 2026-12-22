# HTTP proxy response cache — supported semantics (operator contract)

This document is the **truth contract** for `[site.proxy.cache]` before any
standalone-crate or RFC 9111 marketing claims. Implementation lives in
`crates/synvoid-proxy-cache/`; composition wiring status is documented in
`docs/PROXY_CACHE.md`.

## What may be cached (when wired)

- **Methods:** `GET` and `HEAD` only (configurable via `methods`; default matches).
- **Statuses:** Responses whose status is in `valid_status` (default `200`, `301`, `302`, `304`).
- **Bodies:** Full response collected on the buffered upstream path; **not** `text/event-stream` or other streaming responses selected by `stream_event_responses` / SSE detection.
- **Cookies:** Responses carrying `Set-Cookie` are not stored (cache bypass).
- **Private / no-store:** `Cache-Control: private`, `no-store`, and related cache forbidding headers bypass storage.

## Cache key and Vary

- Default key pattern: `$scheme$request_method$host$site_id$request_uri` (see `ProxyCacheSettings`).
- `vary_by` holds additional request header names; each distinct combination is a separate entry.
- `Cache-Control: no-cache` on the **request** may force revalidation per crate rules.

## Freshness and stale behavior

- `inactive` controls eviction of unused entries (seconds).
- `stale_while_revalidate` and `stale_if_error` enable serving stale entries while refreshing or when upstream errors occur (when configured in `use_stale`).
- `min_uses` requires N hits before an entry is promoted to cacheable storage.

## Invalidation

- No distributed purge API: reload/restart and TTL/inactivity drive eviction.
- Mesh DHT may publish `proxy_cache_preferences` for edges; that path is separate from site TOML on standalone workers.

## Explicit non-goals on the canonical path (current build)

- No cache for WebSocket upgrades, SSE, or chunked streaming upstream bodies on the eggfetch buffered lane.
- Canonical path: `handle_buffered_upstream_request` consults `SiteProxyCacheHandle` from `UpstreamClientRegistry` (pre-transform store/hit). Global cache governor / `TeeBody` streaming semantics remain mesh-adjacent-only per the performance closeout.

## Metrics

When the cache path runs, hits/misses increment `synvoid_metrics::record_proxy_cache_hit/miss`
and appear in admin payloads and `synvoid_edge_proxy_cache_*_total` Prometheus counters
(see `architecture/metrics.md`).