# secure-auth-service

Identity service for a customer web portal: RS256 JWTs with JWKS, rotating refresh tokens with theft detection, TOTP 2FA, brute-force lockout and a full audit trail.

[![CI](https://github.com/pparedesam/secure-auth-service/actions/workflows/ci.yml/badge.svg)](https://github.com/pparedesam/secure-auth-service/actions/workflows/ci.yml)
![Java](https://img.shields.io/badge/Java-17-orange)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.3-brightgreen)
![Spring Security](https://img.shields.io/badge/Spring%20Security-6-green)

## Problem

Customer portals in finance need more than "username + password returns a token". Stolen refresh tokens, credential stuffing and missing audit trails are where real incidents come from. This service handles those cases and stays small enough to read in one sitting.

## Key decisions

1. **Asymmetric signing (RS256) + `/.well-known/jwks.json`.** Other microservices check tokens offline with the public key and never hold a secret that could mint tokens. The `kid` is the RFC 7638 key thumbprint.
2. **Refresh tokens are opaque, single-use and stored as SHA-256 hashes.** Each refresh consumes the token and issues a successor in the same *family*. If a consumed token shows up again, the service treats it as stolen and revokes the whole family, which forces the attacker and the real user to log in again. Other sessions stay alive.
3. **Failures are persisted even though the request fails.** Login and refresh run with `noRollbackFor = AuthException`, and audit events are written in a `REQUIRES_NEW` transaction. Without this, a rollback would quietly undo the failed-attempt counter and the "reuse detected" revocation.
4. **Lockout without user enumeration.** After 5 failures the account is locked for 15 minutes (configurable). Unknown emails get the same 401 and still run a BCrypt comparison, so response timing does not reveal which accounts exist.
5. **TOTP (RFC 6238) is implemented in-house, about 100 lines, and tested against the RFC vectors.** Comparison runs in constant time, the window allows ±1 step of clock drift, and the last accepted step is stored so a code cannot be replayed.
6. **Time is injected (`java.time.Clock`).** Lockout expiry and token expiry are tested by moving a clock forward, not with `Thread.sleep`.

## Architecture

```mermaid
flowchart LR
    Client -->|register / login / refresh| API[AuthController]
    Client -->|Bearer JWT| Me[MeController / AdminController]
    API --> AS[AuthService]
    AS --> RTS[RefreshTokenService<br/>rotation + reuse detection]
    AS --> TS[TokenService<br/>RS256 signer]
    AS --> TOTP[Totp RFC 6238]
    AS --> AUD[AuditService<br/>REQUIRES_NEW]
    RTS --> DB[(PostgreSQL<br/>Flyway)]
    AUD --> DB
    AS --> DB
    RS[Other services] -->|GET /.well-known/jwks.json| JWKS[JwksController]
```

Errors are RFC 7807 `application/problem+json`, including the 401/403 responses that come from the security filter chain.

## Run it

```bash
# Tests (H2, no Docker needed)
mvn verify

# Full stack with PostgreSQL
docker compose up --build
# Swagger UI: http://localhost:8080/swagger-ui.html
```

```bash
# Register and log in
curl -s -X POST localhost:8080/api/v1/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"ana@example.com","password":"correct-horse-battery"}'
curl -s -X POST localhost:8080/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"ana@example.com","password":"correct-horse-battery"}'

# Call a protected endpoint
curl -s localhost:8080/api/v1/me -H "Authorization: Bearer $ACCESS_TOKEN"

# Rotate the refresh token (sending the old one again revokes the session family)
curl -s -X POST localhost:8080/api/v1/auth/refresh -H 'Content-Type: application/json' \
  -d "{\"refreshToken\":\"$REFRESH_TOKEN\"}"

# Turn on 2FA: scan otpauthUri as a QR code, then confirm with a code
curl -s -X POST localhost:8080/api/v1/me/2fa/setup -H "Authorization: Bearer $ACCESS_TOKEN"
curl -s -X POST localhost:8080/api/v1/me/2fa/enable -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' -d '{"code":"123456"}'

# Audit log (admin from docker-compose: admin@example.com)
curl -s localhost:8080/api/v1/admin/audit-events -H "Authorization: Bearer $ADMIN_TOKEN"
```

For production, mount a PEM key pair (`AUTH_JWT_PRIVATE_KEY=file:/run/secrets/jwt.key`, `AUTH_JWT_PUBLIC_KEY=...`). Without it the service generates a temporary key at startup, which is fine for local work only.

## Tech stack

Java 17 · Spring Boot 3.3 · Spring Security 6 (OAuth2 Resource Server, Nimbus JOSE) · Spring Data JPA · PostgreSQL / H2 · Flyway · springdoc-openapi · JUnit 5 + MockMvc · Docker

## What I'd add next

- Key rotation: publish the current and the previous key in JWKS and switch the active `kid` on a schedule.
- Rate limiting per IP (bucket4j) on top of the per-account lockout, to slow down credential stuffing spread across many accounts.
- Hashed one-time recovery codes for users who lose their authenticator device.
