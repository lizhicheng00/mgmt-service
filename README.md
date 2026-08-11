# DevBridge Management Service

`mgmt-service` maps authenticated Huawei IAM identities to DevBridge namespaces and manages
permanent API keys. Tunnel, port, traffic shaping, connection tokens, metering, and quota behavior
remain owned by Relay Controller and Relay Gateway.

## Ownership model

- A Huawei IAM domain maps to one DevBridge billing account namespace.
- An IAM user maps to one principal and receives one non-deletable default resource namespace.
- A principal can create additional resource namespaces; only their display names are mutable.
- API keys belong to a resource namespace. Each namespace can have at most five keys.
- Keys have `read` or `write` permission. The default is `write`.

Public clients never choose identity headers. After API key validation, the trusted edge derives
`namespace` and `accountNamespace` from `GET /v1/me` and overwrites internal forwarding headers.

## Login and API keys

The open-source CLI contains no service credential:

1. A configured API key is used directly when available.
2. Otherwise, IAM authentication is completed by the trusted web or API gateway.
3. `POST /v1/auth/iam/login` maps the IAM identity and returns a five-minute, one-time login token.
4. `POST /v1/auth/api-key` consumes that token and creates a key in the default namespace.
5. The CLI stores only the API key and short-lived connection tokens, never IAM AK/SK.

`X-DevBridge-Proxy-Token` proves that IAM headers came from the trusted gateway. It must never be
embedded in the CLI or exposed to a browser. Replace this adapter when the production APIG identity
integration is available.

An API key is exactly 32 lowercase base36 characters. It has no server-side expiry, is returned only
by the create response, and cannot be recovered later. MySQL stores its HMAC-SHA256 digest keyed by
`API_KEY_PEPPER`; list operations return only a mask. Redis stores only hashed one-time login tokens
with a five-minute TTL, so Redis is not the source of truth for permanent credentials.

## Run locally

Go 1.26 or newer, MySQL 8.4, and Redis 7.4 are supported. Populate `.env` from `.env.example`, then
run:

```bash
docker compose up --build
```

Without Docker, create the database, start Redis, and export the required configuration:

```bash
export DATABASE_DSN='mgmt:password@tcp(localhost:3306)/mgmt_service'
export REDIS_ADDRESS='localhost:6379'
export API_KEY_PEPPER='at-least-32-random-characters-change-this'
export IAM_TRUSTED_PROXY_TOKEN='at-least-32-random-characters-change-this'
go run ./cmd/migrate
go run ./cmd/mgmt-service
```

The service listens on `:8080` by default. OpenAPI is available at `/openapi.yaml`; JetBrains HTTP
requests are in `requests/mgmt-service.http`. Put `proxyToken` in the ignored
`http-client.private.env.json` file.

## Existing namespace binding

Bind existing namespace data before the IAM identity first logs in. Both namespace values may be
the same for an existing primary user:

```bash
go run ./cmd/mgmtctl bind-namespace \
  --iam-domain-id domain-id \
  --iam-user-id user-id \
  --iam-user-name user-name \
  --account-namespace ns-existing-account \
  --namespace ns-existing-user
```

The command is idempotent for the same mapping and refuses to overwrite a different binding. It
only changes the management database; Relay Controller tunnel and billing data is not copied.

## Database migrations

SQL migrations use `golang-migrate` and run as a deployment step. The base schema is contained in
the single `000001_init` migration.

```bash
go run ./cmd/migrate
```

## Checks

```bash
go test ./...
go vet ./...
go build ./cmd/...
```
