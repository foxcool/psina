# 🐕 psina

[![CI](https://github.com/foxcool/psina/actions/workflows/ci.yml/badge.svg)](https://github.com/foxcool/psina/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/foxcool/psina)](https://goreportcard.com/report/github.com/foxcool/psina)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Lightweight, embeddable authentication service for Go microservices.

> **psina** (рус. "псина") — a guard dog that knows pack from strangers.

## Features

- **Dual deployment** — embed as Go library or run as standalone microservice
- **Connect RPC** — gRPC + HTTP/JSON on same port, curl-friendly
- **Stateless JWT validation** — RS256/ES256 with JWKS endpoint for gateway validation
- **Refresh token rotation** — automatic token family revocation on reuse detection
- **Personal access tokens** — opaque, revocable `psn_` tokens for machine clients
- **OAuth sign-in** — Google (OIDC) and GitHub, PKCE and browser-bound state; a provider-verified email takes over an unclaimed password account
- **Wallet sign-in** — Sign-In with Ethereum (EIP-4361) on EVM chains, email-less accounts
- **Closed registration** — one setting stops sign-ups on every path; the operator adds users with a command
- **Roles** — opaque strings in the JWT and the Verify response; authorization stays in your app
- **Audit events** — sign-ins, sessions and PAT changes as structured log records ([docs/audit.md](docs/audit.md))
- **Gateway-ready** — Traefik ForwardAuth, KrakenD JWKS, any OIDC-compatible gateway

## Quick Start

### Run with Docker

```bash
# Development (in-memory store, ephemeral JWT key)
docker run -p 8080:8080 -e PSINA_DEV=true ghcr.io/foxcool/psina:latest

# Production (PostgreSQL + persistent JWT key)
# 1. Apply schema migrations; run this on every upgrade, before the new version starts
docker run --rm --entrypoint atlas ghcr.io/foxcool/psina:latest migrate apply \
  --url "postgres://user:pass@host:5432/psina?sslmode=disable" \
  --dir file:///migrations --revisions-schema atlas

# 2. Start the service
docker run -p 8080:8080 \
  -e PSINA_DB_URL="postgres://user:pass@host:5432/psina?sslmode=disable" \
  -e PSINA_JWT_PRIVATEKEYPATH="/keys/jwt.pem" \
  -v /path/to/keys:/keys:ro \
  ghcr.io/foxcool/psina:latest
```

### Run locally

```bash
git clone https://github.com/foxcool/psina.git
cd psina
go build -o psina ./cmd/psina/...

# Development (in-memory store, ephemeral JWT key)
PSINA_DEV=true ./psina

# With PostgreSQL and a persistent key
PSINA_DB_URL="postgres://user:pass@localhost:5432/psina?sslmode=disable" \
PSINA_JWT_PRIVATEKEYPATH=jwt.pem ./psina
```

Without `PSINA_DEV=true`, an empty `PSINA_DB_URL` or a missing JWT key is a
startup error: either fallback loses every account and session on restart.
A database created by `atlas schema apply` (psina before 0.7.0) is baselined
once before its first `migrate apply`; see
[docs/development.md](docs/development.md), Database Schema.

### Embed in your application

```go
import (
    "github.com/foxcool/psina/auth"
    "github.com/foxcool/psina/provider/local"
    "github.com/foxcool/psina/store/postgres"
    "github.com/foxcool/psina/token"
)

func main() {
    // Initialize components
    store, _ := postgres.NewWithDSN(ctx, dbURL)
    issuer, _ := token.NewWithKey(privateKey)
    provider := local.New(store, store)
    service := auth.NewService(store, store, issuer,
        []auth.Provider{provider}, // registry, keyed by Type()
        auth.WithPAT(store, auth.PATConfig{}), // optional: personal access tokens
    )
    handler := auth.NewHandler(service)
    
    // Mount on your HTTP mux
    path, rpcHandler := authv1connect.NewAuthServiceHandler(handler)
    mux.Handle(path, rpcHandler)
    mux.Handle("/verify", handler.ForwardAuth()) // optional: HTTP ForwardAuth for gateways
}
```

### Test the API

```bash
# Register
curl -X POST http://localhost:8080/auth.v1.AuthService/Register \
  -H "Content-Type: application/json" \
  -d '{"email":"user@example.com","password":"securepass123"}'

# Login
curl -X POST http://localhost:8080/auth.v1.AuthService/Login \
  -H "Content-Type: application/json" \
  -d '{"email":"user@example.com","password":"securepass123"}'

# Verify token (ForwardAuth style)
curl -X POST http://localhost:8080/auth.v1.AuthService/Verify \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <access_token>" \
  -d '{}'

# Refresh tokens
curl -X POST http://localhost:8080/auth.v1.AuthService/Refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token":"<refresh_token>"}'

# Get JWKS for gateway validation
curl http://localhost:8080/.well-known/jwks.json
```

## API Endpoints

| Endpoint | Description |
|----------|-------------|
| `POST /auth.v1.AuthService/Register` | Create account, returns tokens |
| `POST /auth.v1.AuthService/Login` | Authenticate, returns tokens |
| `POST /auth.v1.AuthService/Refresh` | Refresh access token (with rotation) |
| `POST /auth.v1.AuthService/Logout` | Revoke refresh token family |
| `POST /auth.v1.AuthService/Verify` | Validate token — access JWT or PAT (ForwardAuth) |
| `POST /auth.v1.AuthService/CreatePersonalAccessToken` | Mint a PAT (session JWT required) |
| `POST /auth.v1.AuthService/ListPersonalAccessTokens` | List caller's PATs (session JWT required) |
| `POST /auth.v1.AuthService/RevokePersonalAccessToken` | Revoke a PAT by id (session JWT required) |
| `POST /auth.v1.AuthService/GetOAuthURL` | Start OAuth sign-in: provider URL, state, browser binding |
| `POST /auth.v1.AuthService/OAuthCallback` | Finish OAuth sign-in, returns tokens |
| `POST /auth.v1.AuthService/GetChallenge` | Start wallet sign-in: SIWE message to sign |
| `POST /auth.v1.AuthService/AuthenticateWallet` | Finish wallet sign-in with the signature, returns tokens |
| `GET /.well-known/jwks.json` | Public keys for JWT validation |
| `GET /verify` | HTTP ForwardAuth endpoint (Traefik) |
| `GET /healthz` | Liveness probe |
| `GET /readyz` | Readiness probe (checks DB) |
| `GET /health` | Detailed health with version |

## Configuration

Environment variables (prefix `PSINA_`). An empty value for a boolean (`PSINA_COOKIE_SECURE=`, `PSINA_PAT_ENABLED=`, ...) is a startup error, not `false`: set `true` or `false`, or leave the variable unset to keep the default.

| Variable | Default | Description |
|----------|---------|-------------|
| `PSINA_DEV` | `false` | Dev mode: allows the in-memory store and an ephemeral JWT key; otherwise either is a startup error |
| `PSINA_SERVER_PORT` | `8080` | Server port |
| `PSINA_SERVER_TRUSTEDPROXIES` | _(empty)_ | Proxies (CIDRs or IPs, comma-separated) whose `X-Forwarded-For` is believed; empty = the client IP is the connection peer. Set to the subnet of a network only the reverse proxy and psina join; a shared subnet lets every host on it forge the client IP |
| `PSINA_DB_URL` | _(empty)_ | PostgreSQL DSN (empty = in-memory, dev mode only) |
| `PSINA_DB_TABLEPREFIX` | _(empty)_ | Table name prefix for shared DB |
| `PSINA_JWT_PRIVATEKEYPATH` | _(empty)_ | Private key file path (no key = ephemeral, dev mode only) |
| `PSINA_JWT_PRIVATEKEY` | _(empty)_ | Private key PEM (alternative to path) |
| `PSINA_JWT_ALGORITHM` | `RS256` | JWT algorithm: `RS256` or `ES256` |
| `PSINA_REGISTRATION_MODE` | `open` | `closed` refuses to create users: `Register` and a first OAuth or wallet sign-in; existing users sign in as before. Any other value, an empty one included, is a startup error. See [Closed Registration](#closed-registration) |
| `PSINA_TOKEN_REFRESHREUSELEEWAY` | `10s` | Grace for duplicate refreshes of a just-rotated token; `0s` = strict |
| `PSINA_COOKIE_ENABLED` | `false` | Enable HttpOnly refresh token cookies |
| `PSINA_COOKIE_DOMAIN` | _(required if enabled)_ | Cookie domain. A domain broader than the service host (wallet domain, wallet URI or OAuth redirect URI host) logs one startup warning naming the scopes covered and the ones login/logout evicts; with no such host configured the check is skipped and logged once. Not an error: cross-subdomain SSO is legitimate |
| `PSINA_COOKIE_SECURE` | `true` | HTTPS-only cookies |
| `PSINA_COOKIE_SAMESITE` | `strict` | Cookie SameSite: strict, lax, none |
| `PSINA_COOKIE_PATH` | `/` | Cookie path |
| `PSINA_PAT_ENABLED` | `true` | Enable personal access tokens |
| `PSINA_PAT_MAXPERUSER` | `50` | Max PATs per user; `-1` = unlimited |
| `PSINA_PAT_MAXTTL` | `0s` | Max PAT lifetime; `0s` = unlimited |
| `PSINA_PAT_TOUCHINTERVAL` | `1m` | Min interval between last-used updates; `-1ns` = every verify |
| `PSINA_OAUTH_GOOGLE_CLIENTID` | _(empty)_ | Google OAuth client id; set to enable Google sign-in |
| `PSINA_OAUTH_GOOGLE_CLIENTSECRET` | _(empty)_ | Google OAuth client secret |
| `PSINA_OAUTH_GOOGLE_REDIRECTURIS` | _(empty)_ | Allowed redirect URIs, comma-separated (exact match) |
| `PSINA_OAUTH_GITHUB_CLIENTID` | _(empty)_ | GitHub OAuth app client id; set to enable GitHub sign-in |
| `PSINA_OAUTH_GITHUB_CLIENTSECRET` | _(empty)_ | GitHub OAuth app client secret |
| `PSINA_OAUTH_GITHUB_REDIRECTURIS` | _(empty)_ | Allowed redirect URIs, comma-separated (exact match) |
| `PSINA_OAUTH_AUTOLINKEMAIL` | `true` | Link a first OAuth sign-in to an existing account with the same verified email, if it has no OAuth or wallet link yet; takeover rules in [docs/audit.md](docs/audit.md#passworddropped) |
| `PSINA_WALLET_DOMAIN` | _(empty)_ | SIWE domain (e.g. `app.example.com`); set to enable wallet sign-in |
| `PSINA_WALLET_URI` | _(empty)_ | SIWE URI (e.g. `https://app.example.com`); required with the domain |
| `PSINA_WALLET_STATEMENT` | _(empty)_ | Text shown to the signer; optional, single line |
| `PSINA_WALLET_CHALLENGETTL` | `5m` | Time the user has to sign |
| `PSINA_WALLET_EVMCHAINS` | `ethereum=1` | EVM chains as `name=chainID`, comma-separated; the name is the `chain` request field |
| `PSINA_LOGGER_LEVEL` | `info` | Log level: debug, info, warn, error (anything else is a startup error) |
| `PSINA_LOGGER_FORMAT` | `json` | Log format: json, text (anything else is a startup error) |

Or use config file (`-c config.yaml`). Keys are case-insensitive, and two
spellings of one key are an error; a key with no value (YAML null) or an empty
section (`{}`) keeps its defaults — an empty string `""` does not, and for
`registration` each of these is a startup error:

```yaml
server:
  port: 8080
  trustedProxies: [172.30.250.0/29]  # network only the reverse proxy and psina join; empty = ignore X-Forwarded-For
db:
  url: "postgres://user:pass@localhost:5432/psina?sslmode=disable"
  tablePrefix: "auth_"  # optional, for shared databases
jwt:
  privateKeyPath: "/etc/psina/jwt.pem"
  algorithm: ES256  # or RS256
registration:
  mode: open  # closed = no new users, see Closed Registration
token:
  refreshReuseLeeway: 10s  # 0s = strict reuse detection
cookie:
  enabled: true
  domain: "app.example.com"  # the service host; a parent such as example.com logs a startup warning
  secure: true
  sameSite: strict
pat:
  enabled: true
  maxPerUser: 50
  maxTTL: 0s        # 0s = unlimited
  touchInterval: 1m
oauth:
  autoLinkEmail: true
  google:
    clientID: "...apps.googleusercontent.com"
    clientSecret: "..."
    redirectURIs: ["https://app.example.com/oauth/callback"]
  github:
    clientID: "..."
    clientSecret: "..."
    redirectURIs: ["https://app.example.com/oauth/callback"]
wallet:
  domain: "app.example.com"
  uri: "https://app.example.com"
  statement: "Sign in to Example."
  challengeTTL: 5m
  evmChains: ["ethereum=1", "polygon=137"]
logger:
  level: info
  format: json
```

## Closed Registration

> **Check the image first.** psina v0.8 and older does not know this setting,
> ignores it silently and keeps registration open.

By default anyone who reaches psina can create an account. With
`PSINA_REGISTRATION_MODE=closed` (or `registration.mode: closed`) psina creates
no users: `Register` and a first OAuth or wallet sign-in are refused with
`permission_denied`, "registration is closed". Existing users sign in, refresh
and use their tokens as before.

The refusal does not reveal who has an account. `Register` gives the same answer
for every email, taken or not. An OAuth or wallet sign-in is refused only after
the provider or the wallet's signature has proved who is asking, and an existing
account that refuses the link gets the same answer as a missing one.

### Before you close it

Closing registration does not touch the accounts that already exist: whoever
registered while it was open keeps signing in, also under an email you meant for
somebody else. Look through them first, and delete the ones you do not recognize:

```sql
SELECT id, email, created_at FROM users ORDER BY created_at;  -- with db.tablePrefix: <prefix>users
DELETE FROM users WHERE id = '...';  -- with its password, sessions and tokens
```

An access token issued to a deleted account still passes `Verify` until it
expires, 15 minutes at most.

After the restart, check that the startup log has `"registration":"closed"` (the
`starting psina` record, at `logger.level` `info` or lower) and that `Register`
is refused. The mode is read at startup, so registration stays open while any
instance started without it is running.

An empty `registration` section, a `mode` with no value and a misspelling after
the word `registration` (`registration.mod`, `registrationMode`) are startup
errors, in the environment too. A misspelling of that word itself
(`registation.mode`) is ignored like any unknown setting and leaves registration
open: the startup log shows it.

### Adding a user

`psina user create` writes a user to the database, whatever the mode. It reads
the same configuration as the server, so run it in the server's container:

```bash
# Signs in with Google or GitHub: no password to hand over. The first sign-in
# with this verified email links to the account.
docker compose exec psina /psina user create friend@example.com

# Signs in with a password: prints a generated one to pass on.
PASSWORD=$(openssl rand -base64 18)
echo "$PASSWORD" | docker compose exec -T psina /psina user create --password-stdin friend@example.com
echo "$PASSWORD"
```

- The first form needs an OAuth provider and `oauth.autoLinkEmail` on;
  otherwise the command refuses, since nobody could sign in to that account.
- The first provider account to sign in is the one linked. Another provider with
  the same email is refused afterwards, so tell the person which one to use.
- If the email is already taken, the command says so and changes nothing. That
  account may not be the person's: anyone could register the email while
  registration was open. Check when it was created before relying on it.
- psina has no password change yet: the user keeps the password you pass on.
  Prefer the first form where OAuth is on.
- A first OAuth sign-in with the verified email of a password account drops that
  password ([docs/audit.md](docs/audit.md#passworddropped)).
- A wallet cannot be added this way: a wallet's account is created by its first
  sign-in, which needs open registration.

Library users pass `auth.WithClosedRegistration()` to `auth.NewService` and match
`auth.ErrRegistrationClosed`.

## Security

### Token Security

| Parameter | Value | Notes |
|-----------|-------|-------|
| Access Token TTL | 15 min | Short-lived, stateless validation |
| Refresh Token TTL | 7 days | Stored hashed (SHA256) |
| JWT Algorithm | RS256/ES256 | Configurable, ES256 = smaller tokens |
| Password Hash | Argon2id | OWASP recommended: 64MB memory, 3 iterations |
| Personal Access Tokens | opaque `psn_` | Stored hashed (SHA256), revocable, optional expiry |

### Personal Access Tokens

Long-lived opaque tokens for machine clients (CI, MCP servers, scripts). The
plaintext is shown exactly once at creation; only its SHA256 hash is stored.
`Verify` accepts PATs alongside access JWTs, so ForwardAuth works for both.

Management RPCs (create/list/revoke) require a session JWT — a PAT cannot
mint, list, or revoke PATs, so a leaked token cannot escalate. Scopes are
stored for forward compatibility but not enforced yet.

A browser client may add `X-Expected-User-Id` with the id of the user its page
shows. Tabs share the session cookie, so somebody else may have signed in
meanwhile; the management RPCs then answer `unauthenticated` instead of acting
for the new user. The header is optional and grants nothing. A gateway that
answers CORS for a client on another origin has to allow it.

### Refresh Token Rotation

psina implements [RFC 6819](https://datatracker.ietf.org/doc/html/rfc6819) refresh token rotation:

1. Each refresh returns a new token pair
2. Old refresh token is revoked atomically: of concurrent refreshes with one token, exactly one rotates it
3. If a revoked token is reused → entire token family is revoked
4. Security event logged with user context

Duplicate refreshes from one client (two tabs, a retried request) would trip
step 3 and log the user out. Within `PSINA_TOKEN_REFRESHREUSELEEWAY` (default
`10s`) of a rotation, the same token yields another pair in the same family
instead — but only while it is the family's latest rotation, the token is not
expired and the session has not ended (logout or reuse detection). The
price: a stolen token replayed inside that window is not detected (it is
logged at info level). Set `0s` for strict detection.

Logout ends the whole session: it revokes every token of the family, including
siblings minted within the leeway.

### Production Checklist

- [ ] Use a persistent JWT key, RSA or EC (`PSINA_JWT_PRIVATEKEYPATH`)
- [ ] Use PostgreSQL (`PSINA_DB_URL`) and run `atlas migrate apply` before each upgrade starts
- [ ] Enable TLS termination (reverse proxy)
- [ ] Behind a proxy, set `PSINA_SERVER_TRUSTEDPROXIES` to a network only the proxy and psina share, or audit records log the proxy's IP
- [ ] Set `PSINA_REGISTRATION_MODE=closed` unless anyone may create an account
- [ ] Set up rate limiting at the gateway (built-in limits are on the roadmap)
- [ ] Ship audit events (`audit=true` records on stdout) to a log collector — see [docs/audit.md](docs/audit.md)

## Gateway Integration

### Traefik ForwardAuth

```yaml
http:
  middlewares:
    psina-auth:
      forwardAuth:
        address: "http://psina:8080/verify"
        authRequestHeaders:
          - "Authorization"
          - "Cookie"  # if cookies enabled
        authResponseHeaders:
          - "X-User-Id"
          - "X-User-Email"
          - "X-User-Roles"
```

### KrakenD JWKS

```json
{
  "extra_config": {
    "auth/validator": {
      "alg": "RS256",
      "jwk_url": "http://psina:8080/.well-known/jwks.json",
      "issuer": "psina",
      "cache": true,
      "disable_jwk_security": true
    }
  }
}
```

`disable_jwk_security: true` is required when KrakenD fetches the JWKS over
plain HTTP (in-cluster service-to-service). Drop it when the JWKS is served over
HTTPS.

See [deploy/examples/](deploy/examples/) for complete configurations, and
[deploy/e2e/](deploy/e2e/) for a runnable Traefik + KrakenD test stand
(`make test-e2e`).

## Development

```bash
# Prerequisites: Go 1.26+, Docker, make

# Start dev environment (postgres + hot reload)
make up

# Run tests
make test-unit           # unit tests
make test-integration    # requires Docker (testcontainers)
make test-e2e            # gateway e2e stand (Traefik + KrakenD), requires Docker

# Generate protobuf
make gen

# Generate a migration after editing schema.hcl
make migrate-diff name=<what_changed>
```

## Architecture

Hexagonal architecture with pluggable providers and stores:

```text
auth/        # Service layer (orchestration + ports)
entity/      # Domain types
token/       # JWT issuer (pure crypto)
provider/    # Auth providers (local, oauth, wallet)
store/       # Storage backends (postgres, memory)
```

See [docs/architecture.md](docs/architecture.md) for details.

## Roadmap

| Version | Features | Status |
|---------|----------|--------|
| v0.1 | Local auth, JWT, PostgreSQL | ✅ Released |
| v0.2 | Personal access tokens, standalone (cookies, ES256, health probes, table prefix), gateway e2e, security CI, user roles | ✅ Released |
| v0.3 | Packages moved to the module root (breaking import paths), typed provider errors | ✅ Released |
| v0.4 | Atomic refresh rotation with a duplicate-refresh leeway | ✅ Released |
| v0.5 | OAuth sign-in: Google (PKCE, OIDC nonce, browser-bound state), GitHub | ✅ Released |
| v0.6 | Web3 wallet auth: SIWE (EIP-4361) for EVM chains | ✅ Released |
| v0.7 | Audit logging, versioned migrations (breaking), trusted proxies for the client IP (breaking) | ✅ Released |
| v0.8 | A provider-verified email takes over an unclaimed password account (breaking: `autoLinkEmail`, `OAuthIdentityStore`) | ✅ Released |
| v0.9 | Rate limiting, Prometheus metrics | 📋 Planned |
| later | Passkeys (WebAuthn), TOTP 2FA | 📋 Planned |
| v1.0 | Stable API | 📋 Planned |

## License

MIT — see [LICENSE](LICENSE)
