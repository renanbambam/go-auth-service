# go-auth-service

Authentication service in Go — register, login, token refresh, and revocation,
with rate limiting per IP.

I picked Go for this one because almost none of the backend devs I know here in
Brazil have any Go on their GitHub, and I wanted to understand first-hand why
companies like Cloudflare, Uber and half the infra world reach for it over Java
or Python for this kind of workload. Coming from Spring Boot, the biggest shift
was the error handling: no exceptions, no inheritance, interfaces satisfied
implicitly instead of declared. Took a couple of days to stop fighting it, and
after that the code ended up more explicit than the equivalent Spring service —
nothing hidden behind an `@Autowired` or a proxy.

## What it does

- Register / login with bcrypt-hashed passwords
- Access + refresh tokens (JWT, HS256)
- Refresh token rotation — using a refresh token revokes it and issues a new one,
  so a leaked refresh token is only good for a single reuse window
- Token revocation via a Redis blacklist keyed by the token's `jti`
- Per-IP rate limiting on the `/auth` routes, also backed by Redis
- A protected `/api/me` route to prove the JWT middleware works end to end

## Endpoints

| Method | Path            | Description                                  |
|--------|-----------------|-----------------------------------------------|
| POST   | /auth/register  | Create account                                |
| POST   | /auth/login     | Login, returns access + refresh tokens        |
| POST   | /auth/refresh   | Exchange refresh token for a new token pair   |
| POST   | /auth/revoke    | Revoke a token (adds its jti to the blacklist)|
| GET    | /api/me         | Protected route — requires a valid access token|

## Stack

Go 1.22 · Chi · PostgreSQL 16 · Redis 7 · Docker Compose

## Architecture

Ports and adapters. `internal/domain` has no imports outside the standard
library — no framework types leak into it. `internal/service` only talks to
the interfaces in `internal/domain/port`; the concrete Postgres repository,
Redis token store and bcrypt hasher live under `internal/adapter` and get
wired together in `cmd/server/main.go`. Handlers only decode the request,
call the service, and translate the result into an HTTP response — no
business rules in the handler layer.

## Running

```
make docker-up
make migrate DATABASE_URL=postgres://auth:auth@localhost:5432/authdb?sslmode=disable
make run
```

```
# register
curl -X POST http://localhost:8080/auth/register \
  -d '{"email":"user@example.com","password":"securepass123"}'

# login
curl -X POST http://localhost:8080/auth/login \
  -d '{"email":"user@example.com","password":"securepass123"}'

# use the access token
curl http://localhost:8080/api/me -H "Authorization: Bearer <access_token>"
```

## Token strategy

Access tokens live 15 minutes, refresh tokens 7 days. Revoking a token doesn't
touch the database — it writes the token's `jti` into Redis with a TTL equal
to whatever time the token had left, so the blacklist cleans itself up and a
revocation check on every request is just a Redis `GET`.

## Tests

```
make test
```

The service layer is tested with an in-memory fake repository and token
store, no real Postgres or Redis needed. Covers register validation, login
success/failure, revocation, and the refresh rotation behavior (old refresh
token stops working after use).

## Known limitations

- Single static JWT secret — no key rotation, so a leaked secret means
  reissuing every token in the system
- No email verification or password reset flow
- Rate limiting is a plain Redis `INCR` per IP per window. Fine for one
  instance; running several app instances behind a load balancer would need
  a proper sliding window instead of this fixed one
- No refresh token family tracking — rotation invalidates the token that was
  just used, but doesn't detect reuse of an already-rotated token as a signal
  of theft
- bcrypt cost is fixed at 12; that's a guess at a reasonable tradeoff, not
  something I've actually load-tested on the target hardware
