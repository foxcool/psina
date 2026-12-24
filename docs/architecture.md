# psina — Architecture Documentation

## Overview

Modular authentication service. Embeddable as
Go library or deployable as standalone microservice.

Based on arc42 template + C4 model.

---

## 1. Introduction and Goals

### 1.1 Requirements

**Business Requirements:**

- Reusable authentication
- Embed in monolith or deploy as separate service
- Multiple auth providers (local, OAuth/OIDC, Web3 wallets, passkeys)
- Easy integration with API gateways (Traefik, KrakenD)
- Open source (MIT license)

**Functional Requirements:**

Implemented:

- User registration and login (username/password)
- JWT token issuance with refresh token rotation and reuse detection
- Personal access tokens for machine clients
- User roles as opaque strings in the JWT and Verify response
- OAuth 2.0 / OIDC sign-in with PKCE and browser-bound state (Google, GitHub)
- Web3 wallet sign-in with SIWE (EIP-4361) on EVM chains
- A provider-verified email takes over a password account that has no linked
  identity: local registration never verifies the email, so the password is
  dropped and its sessions and PATs ended in one store transaction, and a
  credential epoch refuses tokens issued before it
  ([audit.md, `password.dropped`](audit.md#passworddropped))
- A provider account is linked by email only to an account that has no linked
  identity yet; a second provider cannot be added
  ([audit.md, `oauth.link`](audit.md#oauthlink))
- Versioned schema migrations (Atlas): `schema.hcl` is authored, `migrations/`
  is what instances run
- JWKS endpoint for gateway validation
- Traefik ForwardAuth integration
- Audit events for sign-ins, logouts, refused refreshes and PAT changes as
  structured log records ([audit.md](audit.md))

Planned (release order in the [README roadmap](../README.md#roadmap)):

- Rate limiting, metrics
- WebAuthn/Passkeys, TOTP 2FA

**Non-functional Requirements:**

- Token validation < 10ms (in-memory JWKS cache)
- Auth flow < 100ms
- Horizontal scalability: access-token validation is stateless; sessions,
  PATs and OAuth state live in the shared database
- Single binary deployment

### 1.2 Quality Goals

| Priority | Goal              | Metric                          |
| -------- | ----------------- | ------------------------------- |
| 1        | **Embeddability** | Import and use in 10 lines of code  |
| 2        | **Extensibility** | Add new provider in < 200 LOC       |
| 3        | **Security**      | OWASP compliance, Argon2id, RS256   |
| 4        | **Operability**   | Single binary, < 5 min setup        |

### 1.3 Stakeholders

| Role                | Expectations                      |
| ------------------- | --------------------------------- |
| Go developers       | Simple import, clear API          |
| Platform engineers  | Gateway compatibility, monitoring |
| Security engineers  | Audit logs, secure defaults       |

---

## 2. Constraints

### 2.1 Technical

- **Language**: Go 1.26+
- **Database**: PostgreSQL 17+ (primary), in-memory store (dev/testing)
- **Protocol**: Connect RPC (gRPC + HTTP/JSON on same port)
- **Container**: Docker, single binary

### 2.2 Standards Compliance

- OAuth 2.0 (RFC 6749), PKCE (RFC 7636), OAuth 2.0 Security BCP (RFC 9700)
- OpenID Connect Core 1.0
- JWT (RFC 7519), JWK (RFC 7517)
- Sign-In with Ethereum (EIP-4361)
- Planned: WebAuthn Level 2 (W3C)
- OWASP Authentication Cheat Sheet

---

## 3. Context and Scope

### 3.1 System Context (C1)

```mermaid
graph TB
    WebApp[Web App]
    MobileApp[Mobile App]
    APIClient[API Client]
    
    Gateway[API Gateway<br/>Traefik/KrakenD]
    
    psina[psina<br/>Authentication Service]
    ServiceA[Service A<br/>Business Logic]
    ServiceB[Service B<br/>Business Logic]
    
    WebApp --> Gateway
    MobileApp --> Gateway
    APIClient --> Gateway
    
    Gateway -->|Token validation| psina
    Gateway -->|Forward with user_id| ServiceA
    Gateway -->|Forward with user_id| ServiceB
    
    ServiceA -->|Login/Register| psina
    ServiceB -->|Login/Register| psina
```

**Interactions:**

- Gateway → psina: Token validation (ForwardAuth or JWKS)
- Apps → psina: Login, register, refresh tokens
- Gateway → Services: Forward requests with X-User-Id header

### 3.2 Responsibility Boundary

```mermaid
graph TB
    subgraph Application["Application Layer (Business Services)"]
        AuthZ[Authorization<br/>who can do what]
        BizLogic[Business Logic<br/>domain rules]
        Ownership[Resource Ownership<br/>checks]
        Orchestration[Multi-Service<br/>Orchestration]
    end
    
    subgraph psina["psina (Authentication Service)"]
        AuthN[Authentication<br/>who are you]
        CredMgmt[Credential<br/>Management CRUD]
        JWT[JWT Issuance<br/>& Validation]
        Claims[Generic Claims<br/>Storage]
    end
    
    Application -->|JWT with user_id + claims| psina
    
    style Application fill:#e1f5ff
    style psina fill:#fff4e1
```

**psina Responsibilities:**

- Authentication primitives (who are you?)
- Credential CRUD operations
- JWT issuance and validation
- Generic claims storage (no interpretation)
- **NO authorization logic**

**Application Responsibilities:**

- Authorization (who can do what?)
- Business logic and domain rules
- Resource ownership checks
- Multi-service orchestration (e.g., cleanup before user deletion)

psina has no user-deletion RPC yet; an embedding application calls
`UserStore.Delete`, which drops everything the user owns.

---

## 4. Solution Strategy

### 4.1 Architectural Patterns

- **Hexagonal Architecture**: Domain isolated from adapters
- **Plugin System**: Providers as pluggable modules
- **Dual Deployment**: Library (import the packages) or microservice (cmd/)
- **Stateless access tokens**: `Verify` checks a JWT without a database read;
  refresh sessions, PATs and the credential epoch are stored
- **Single Port**: gRPC + HTTP/JSON + gRPC-Web via Connect RPC

### 4.2 Technology Choices

| Aspect        | Choice          | Rationale                                |
| ------------- | --------------- | ---------------------------------------- |
| RPC           | Connect RPC     | gRPC + HTTP/JSON, same port, no proxy    |
| JWT signing   | RS256 / ES256   | Asymmetric, gateways validate w/o secret |
| Password hash | Argon2id        | Current best practice                    |
| Protobuf      | buf (local)     | Lint and breaking-change check in CI     |
| Schema        | Atlas           | HCL source, generated versioned SQL      |

### 4.3 Why Connect RPC

**gRPC-Gateway** requires a proxy layer:

```text
HTTP client ──► Gateway (port 8080) ──► gRPC server (port 50051)
```

**Connect RPC** serves everything on one port:

```text
HTTP/JSON ─┐
gRPC      ─┤──► Single server (port 8080)
gRPC-Web  ─┘
```

Benefits:

- curl-friendly: `curl -d '{...}' http://psina/auth.v1.AuthService/Login`
- Standard net/http middleware works

### 4.4 Personal Access Tokens

Opaque, long-lived credentials for machine clients (CI, MCP servers,
scripts), as an alternative to short-lived JWTs:

- **Format**: `psn_` prefix + 32 random bytes (base64url). The prefix lets
  `Verify` route cheaply: PATs go to a store lookup, everything else stays on
  the stateless JWT path. ForwardAuth therefore accepts both.
- **Storage**: only the SHA256 hash is persisted; the plaintext is returned
  exactly once at creation. The public handle (`id`) is a separate UUID, so
  the hash algorithm is not frozen into the API.
- **Revocation**: a row delete — no revocation list, no token state machine.
- **Management requires a session**: create/list/revoke RPCs reject PATs and
  accept only access JWTs. A leaked PAT cannot mint replacements or revoke
  siblings.
- **Limits**: per-user count cap and optional max TTL (`auth.PATConfig`).
  The count cap is checked atomically by the store (`SavePATLimited`,
  expired tokens do not count and are pruned); the TTL cap by the service.
  Last-used tracking is throttled
  (`TouchInterval`) to avoid a DB write per verification on the hot
  ForwardAuth path.
- **Scopes**: stored for forward compatibility, not yet enforced.

PAT support is optional: the feature is off unless `auth.WithPAT(store, cfg)`
is passed to `auth.NewService` (the standalone server wires this from the
`pat.*` config keys, enabled by default).

### 4.5 Client IP Behind a Gateway

Behind a gateway the connection peer is the gateway, not the client. The
client address goes into audit events ([audit.md](audit.md)) and the
refresh-reuse log, and will key rate limiting:

- **Default: the peer is the client.** `X-Forwarded-For` and `X-Real-IP` are
  ignored: any client can write them.
- **Trusted proxies**: when the peer is inside `server.trustedProxies`
  (`auth.WithTrustedProxies`), `X-Forwarded-For` is walked right to left. Each
  trusted proxy appends the address it received from, so the first untrusted
  hop is the client; entries left of it are the client's own claims. Without
  `X-Forwarded-For`, a trusted peer's `X-Real-IP` is used.
- **What to trust**: addresses only the gateway can hold. In Docker that is
  the subnet of a network only the gateway and psina join
  (`deploy/examples/docker-compose-traefik.yaml`); a shared network's subnet
  lets every container on it forge the client IP.

---
