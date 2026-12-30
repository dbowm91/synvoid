# Admin API authentication

SynVoid admin clients authenticate in one of three ways:

1. **Bearer API token** — `Authorization: Bearer <token>` on any `/api/*` route. Non-browser automation (curl, Carton, Terraform) should use this.
2. **Browser session** — exchange a valid bearer token at `POST /api/auth/session`, or (when enabled) sign in with username/password at `POST /api/auth/login`. The server returns an HttpOnly session cookie and an `X-CSRF-Token` header; mutating browser calls must send the CSRF header.
3. **Scoped agent token** — separate credential map for site-deploy agents (`/api/agent/*`).

## API tokens (`[admin]`)

| Field | Role |
|-------|------|
| `token` | Default bearer secret (also aliased as `api_key` in older configs). |
| `token_env_var` | Optional environment variable that overrides `token` when set. |
| `api_tokens` | Map of **name → entry**. Each entry may set `token`, `token_env`, and optional `role` (`admin` or `read_only`). Every resolved secret is accepted for bearer auth (constant-time bcrypt verify against each hash). |

Named tokens are for rotation and least-privilege automation (for example `ci`, `carton`, `backup`) without sharing the primary operator token. Set `role = "read_only"` on tokens that should only call safe read APIs (`GET`/`HEAD`/`OPTIONS`); mutating methods return **403**. Omit `role` or set `role = "admin"` for full operator access (Carton site pushes need `admin`). The primary `[admin].token` is always full admin. `GET /api/config/main` redacts `token` and every `api_tokens.*.token` value.

Minimum length and weak-pattern rules apply to the primary token and every named token.

## Optional password login (`[admin.browser_auth]`)

```toml
[admin.browser_auth]
enabled = true
```

When `enabled = true`, composition loads a **synvoid-auth** store at `<config_dir>/auth/store.json` (same on-disk layout as site basic-auth users, but under the config directory). `POST /api/auth/login` with JSON `{"username","password"}` verifies credentials through `AuthManager::verify_login` and, on success, issues the same HttpOnly admin session as `POST /api/auth/session`.

That path is exempt from blanket bearer/session auth and CSRF middleware **only** while `enabled = true` (exact path `/api/auth/login`, not a prefix). IP rate limiting and lockout still apply; failed passwords count toward the shared admin auth limiter.

Create users with the synvoid-auth APIs or by seeding the store out of band; only operators who should access the admin panel belong in this store.

### MFA gap

There is **no MFA/TOTP/WebAuthn step** on the admin login path today. Password login is single-factor only. Bearer tokens remain the recommended credential for automation. Treat `browser_auth` as appropriate for trusted networks only until a second factor is designed.

## Audit log on disk

Successful and failed admin actions are appended to:

```text
<config_dir>/admin_audit/audit.log
```

Each line is a JSON `AuditLog` record (mode `0600` on Unix). On startup, `build_admin_state` loads recent entries into memory so `GET /api/audit` includes history across restarts.

## Rate limiting and lockout

Failed bearer and password attempts share the admin IP rate limiter/lockout in `synvoid-admin` (see `architecture/auth.md`). Authentication backend overload returns **503** (`Busy`), not 401.