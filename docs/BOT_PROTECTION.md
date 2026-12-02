# Bot Protection

SynVoid provides comprehensive bot detection and mitigation to protect your applications from automated traffic, scrapers, and AI crawlers.

## Overview

Bot protection is integrated into the WAF pipeline and operates at multiple levels:

```
Request → IP Reputation → User-Agent Analysis → Behavioral Analysis → Challenge → Decision
```

## How Bot Detection Works

### 1. IP Reputation

Checks against known malicious IP databases and tracks:
- Previously flagged attack sources
- Datacenter IPs (often used for scraping)
- Proxy/VPN detection
- Geographic anomalies

### 2. User-Agent Analysis

Analyzes the User-Agent header to identify:
- Known search engine crawlers (allowlisted)
- Known malicious bots
- AI crawler signatures
- Anomalous or missing User-Agents

### 3. Behavioral Analysis

Monitors request patterns for:
- Unusual request rates
- Crawling patterns (sequential URLs)
- Headless browser indicators
- Automation tool signatures

### 4. Challenge System

Challenges suspicious clients with:
- JavaScript challenges
- CSS honeypot traps
- Proof-of-work challenges (12 second timeout)

## Configuration

### Basic Setup

```toml
[defaults.bot]
block_ai_crawlers = true
```

`[defaults.bot]` has no `enabled` key — `block_ai_crawlers` (default `true`) and
`enable_css_honeypot` (default `true`) are the individual switches.

### Known Bots Allowlist

Allow legitimate crawlers:

```toml
[defaults.bot]
known_bots_allow = [
    "googlebot",
    "googleother", 
    "bingbot",
    "yandex",
    "duckduckbot",
    "slurp",
    "applebot",
    "facebookexternalhit",
    "twitterbot"
]
```

The shipped default is `["googlebot", "bingbot", "yandex", "duckduckbot",
"facebookexternalhit", "twitterbot", "slackbot", "linkedinbot", "whatsapp",
"discordbot", "telegrambot", "sogoumobilebrowser"]`: search indexers plus the
major link-preview fetchers and the Sogou mobile browser token (the `sogou`
crawler family itself stays blocked). The wider list above is opt-in.

### AI Crawler Blocking

Block AI training crawlers. `ai_crawlers_block` is a flat list of User-Agent substrings
(there is no `[defaults.bot.ai_crawlers]` sub-table):

```toml
[defaults.bot]
block_ai_crawlers = true

ai_crawlers_block = [
    "GPTBot",
    "ChatGPT-User",
    "ClaudeBot",
    "Google-Extended",
    "Amazonbot",
    "anthropic-ai",
    "cohere-ai",
    "PerplexityBot",
    "YouBot"
]
```

### JavaScript Challenge

Challenge suspicious clients with JavaScript. There is no `[defaults.bot.js_challenge]`
sub-table and no `secret` key — the JS challenge is a boolean plus a difficulty:

```toml
[defaults.bot]
enable_js_challenge = true
js_difficulty = 1        # integer 1..=; default 1
challenge_cookie_name = "synvoid_challenge"
challenge_window_secs = 300
```

### CSS Honeypot

Add invisible trap links that only bots follow. The honeypot is a single boolean under
`[defaults.bot]`; trap paths are not configurable here:

```toml
[defaults.bot]
enable_css_honeypot = true
```

### Proof-of-Work Challenge

Challenge suspicious clients with computational PoW. PoW defaults live at
`[defaults.pow_challenge]` (**not** under `[defaults.bot]`), and `difficulty` is an integer
work factor, not a `easy`/`medium`/`hard` string:

```toml
[defaults.pow_challenge]
enabled = true
difficulty = 6            # integer work factor; default 6
adaptive_difficulty = true
max_difficulty = 12
timeout_secs = 60         # default 60 seconds
window_secs = 300
prefer_wasm = true

[defaults.pow_challenge.block]
enabled = false
ban_duration = "1h"
```

| Key | Default | Description |
|-----|---------|-------------|
| `difficulty` | `6` | Integer work factor (higher = slower to solve) |
| `adaptive_difficulty` | `true` | Scale difficulty to measured throughput |
| `max_difficulty` | `12` | Ceiling when adaptive difficulty is on |
| `timeout_secs` | `60` | How long a client has to submit a solution |
| `window_secs` | `300` | Rate-limit window for PoW attempts |

### Challenge engine lifecycle

The challenge engine is assembled once at process start from
`[defaults.pow_challenge]`, `[defaults.css_challenge]` and the trap flag in
`[defaults.bot]`, and it owns process-global state (per-IP attempt windows, CSS
sessions, honeypot strikes). A config reload carries that state forward but does
not rebuild the engine: changing those tables is restart-required.

Per-site `[site.bot] challenge_type` selection is live:

| `challenge_type` | Effect |
|---|---|
| unset or unknown | the engine's assembled priority |
| `"pow"` | PoW only, when the PoW engine is assembled |
| `"css"` | CSS only, when the CSS engine is assembled |
| `"mesh_pow"` | mesh PoW only, when the mesh engine is assembled |
| `"none"` | no challenge for this site |

`enable_js_challenge = false` suppresses the `Challenge` class for that site; it
does not stop the AI-crawler or scraper lists from blocking or tarpitting.
Requesting a mechanism that was not assembled also suppresses the challenge
instead of rendering a page that cannot be solved.

A solved challenge is recorded in a cookie (`challenge_cookie_name` for PoW,
`<challenge_cookie_name>_css_verified` for CSS) and the WAF consults it before
issuing another challenge. The PoW route `POST /_waf_pow_verify` and its assets
(`/_waf_pow.js`, `/_waf_pow_nojs.js`, `/_waf_pow_fallback.js`,
`/_waf_pow.wasm`) are served only while the PoW engine is assembled. Assets come
from the bundled `static/` directory; a missing `pow.wasm` (a build artifact) is
a 404 rather than a broken page.

The verification cookie is a proof of work, not a secret. On a TLS listener both
the response cookie and the page script set `Secure`; on a plaintext listener
neither does, because a browser discards a `Secure` cookie set over `http` and
the client would solve the challenge and then be challenged again forever.
`Secure` is therefore not unconditional. Over plaintext the cookie is observable
and replayable on the wire, so a plaintext challenge is a speed bump only — it
raises the cost of automation, it does not authenticate the client. Terminate
TLS at SynVoid, or accept that boundary, when the challenge is load-bearing.

A solve redirects to the `Referer` path only when that path is root-relative and
cannot normalize into another origin (`//host`, `/\host`, control characters and
cross-origin referers all fall back to `/`).

### Crawler identity verification

A `User-Agent` that names an allowlisted crawler is no longer identity by
itself. `[defaults.bot] crawler_verification` decides what happens when the
name cannot be confirmed:

| Value | Behaviour for an unconfirmed crawler UA |
|---|---|
| `"challenge"` (default) | challenge it; a browser cookie proves a browser, not a crawler |
| `"block"` | 403 |
| `"allow"` | today's behaviour; the check is disabled entirely |

Confirmation is forward-confirmed reverse DNS: the address's PTR name must end
with the crawler family's domain (`googlebot.com`/`google.com`,
`search.msn.com`, `yandex.com`, `applebot.apple.com`, `duckduckgo.com`, ...) and
a forward lookup of that name must return the address. Lookups run on a bounded
background consumer (8 concurrent), never on the request path. The invariant
is at most 8 outstanding resolver calls, including calls that exceed the
2-second slow-lookup threshold: that threshold emits
`synvoid_waf_crawler_lookup_slow_total` but does not cancel a blocking resolver
or release its semaphore permit. The OS resolver budget bounds blocking work;
a stuck resolver occupies one of the 8 slots and queue depth can rise.

The first request from a new address is `Unknown` and is allowed, and the result
is cached. `crawler_cache_secs` (3600) is the positive TTL,
`crawler_negative_cache_secs` (600) the negative one. The pending queue is
bounded (1024 entries by default); when full, new verification results stay
`Unknown` (allow) rather than blocking or changing policy. Monitor
`synvoid_waf_crawler_lookup_total{result="queue_full"}` and alert when it is
non-zero over a sustained 5-minute window; any increase in that window
indicates saturation requiring investigation. A resolver failure also
resolves to `Unknown` (allow).

rDNS is not authentication: an attacker who controls both the PTR and the
forward zone can still spoof a crawler. It raises the cost from one header to
two zones; it is not proof of ownership.

`enable_isbot_detection = true` keeps the bundled `isbot` dataset enabled; set
it to `false` to rely on the configured lists only.

### Per-site bot surface

`[site.bot]` overrides the global policy: `block_ai_crawlers`,
`block_scrapers`, `ai_crawlers_block`, `scraper_patterns`, `exempt_paths` and
`exempt_methods`. A list set on a site **replaces** the shipped list for that
site; it does not extend it. Exemptions discharge the Challenge and Tarpit
classes only: a confirmed AI crawler still receives 403 on an exempt path.
`exempt_methods` defaults to empty; there is no hidden HEAD/OPTIONS exemption.

**An empty UA is tarpitted; a missing one is not.** A `User-Agent` header that
is present but empty takes the tarpit path. A request with no `User-Agent`
header at all stays allowed, as it always has: a client that wants to lie
simply sends a UA, so tarpitting headerless requests would buy no enforcement
while stalling internal health probes and minimal HTTP clients. Health checks
that send an empty UA, or an automation UA such as `curl`, can declare
`exempt_paths`/`exempt_methods` if they must not be challenged or tarpitted.

### IP Whitelist

Whitelist specific IPs or ranges. There is no `[defaults.bot.whitelist]` section; bot
exemptions use the site whitelist:

```toml
[site.whitelist]
networks = [
    "10.0.0.0/8",
    "192.168.0.0/16"
]
```

## Bot Categories

| Category | Description | Default Action |
|----------|-------------|----------------|
| **Search Engine** | Google, Bing, etc. | Allow |
| **Social Media** | Facebook, Twitter bots | Allow |
| **AI Crawler** | GPTBot, ClaudeBot, etc. | Block (configurable) |
| **Security Scanner** | sqlmap, nikto, etc. | Block |
| **Scraper** | Generic scraping tools | Block |
| **Headless Browser** | Puppeteer, Selenium | Challenge (PoW: 60s timeout) |
| **Unknown** | No recognized signature | Challenge (PoW: 60s timeout) |

## Testing Bot Protection

```bash
# Test with a scraper user agent (should be blocked)
curl -H "Host: example.com" \
  -H "User-Agent: sqlmap/1.4" \
  http://localhost/

# Test with Google bot (should be allowed)
curl -H "Host: example.com" \
  -H "User-Agent: Mozilla/5.0 (compatible; Googlebot/2.1)" \
  http://localhost/

# Test with AI crawler (depends on config)
curl -H "Host: example.com" \
  -H "User-Agent: CCBot/2.0" \
  http://localhost/
```

## Troubleshooting

### Legitimate Traffic Being Blocked

1. Check which bot category is blocking:
```bash
tail -f /var/log/synvoid/access.log | grep -i bot
```

2. Add to allowlist:
```toml
[site.whitelist]
ips = ["YOUR_IP"]
networks = ["YOUR_IP/32"]
```

3. Lower challenge strictness:
```toml
[defaults.bot]
enable_js_challenge = false  # Disable the JS challenge
js_difficulty = 1            # Or lower the work factor
```

### Googlebot Being Blocked

Verify the User-Agent is actually Googlebot (attackers may spoof it):

```toml
[defaults.bot]
# Googlebot performs reverse DNS lookup to verify
# Add extra allowlist just in case
known_bots_allow = ["googlebot", "googleother"]
```

### Too Many Challenges

If too many legitimate users are being challenged:

```toml
[defaults.bot]
block_ai_crawlers = false  # Disable AI crawler blocking
enable_js_challenge = false  # Disable JS challenge

[defaults.pow_challenge]
difficulty = 4             # Lower the PoW work factor (default 6)
```

## Metrics

Bot detection does not export its own metrics series. Bot, challenge and PoW decisions
appear in the standard WAF blocking counters — per-attack-type blocks are available on the
admin API at `GET /api/stats` under `blocked_by_type`, and there is no
`synvoid_bot_detected` / `synvoid_bot_challenged` / `synvoid_bot_blocked` series.

## See Also

- [ATTACK_DETECTION.md](./ATTACK_DETECTION.md) - Attack detection details
- [FLOOD_PROTECTION.md](./FLOOD_PROTECTION.md) - Connection-level protection
- [CONFIGURATION.md](./CONFIGURATION.md) - Bot configuration options
- [TROUBLESHOOTING.md](./TROUBLESHOOTING.md) - Debugging bot issues
- [FAQ.md](./FAQ.md) - Common bot protection questions
