# DevBridge Management Service

`mgmt-service` maps authenticated Huawei IAM identities to DevBridge namespaces and manages
opaque API keys. Tunnel, port, connection token, metering, and quota behavior remain owned by
Relay Controller and Relay Gateway.

## Identity model

- A Huawei IAM domain maps to one DevBridge account namespace.
- An IAM user maps to one principal and one resource namespace in the first release.
- Users under the same IAM domain have isolated resource namespaces and share the account quota.
- An API key is bound to one principal and its resource namespace.

Public clients never choose their namespace. After API key validation, a trusted gateway derives
`namespace` and `accountNamespace` from `GET /v1/me` and overwrites the corresponding internal
request headers.

## Authentication flow

1. A CLI uses a configured or keyring API key when one is available.
2. Otherwise, the CLI signs `POST /v1/auth/iam/exchange` with Huawei IAM AK/SK.
3. An IAM-authenticating gateway validates the signature and injects stable IAM domain and user IDs.
4. The service resolves the namespace and returns an API key once.
5. The CLI stores only the API key and short-lived connection token. AK/SK stays in process memory.

The current adapter uses `X-DevBridge-Proxy-Token` to ensure IAM identity headers came from a
trusted gateway. The service must not be exposed directly. When the production APIG integration is
available, replace this adapter; do not accept IAM identity headers from public callers.

Repeated IAM exchange with the same `clientId` revokes that client's previous API key and returns a
replacement. API key plaintext is never stored. The database contains an HMAC-SHA256 digest keyed
by `API_KEY_PEPPER`.

## Run locally

Go 1.26 or newer and MySQL 8.4 are supported. Copy `.env.example` to `.env`, replace every value,
then run:

```bash
docker compose up --build
```

Without Docker, create the database and export the required configuration:

```bash
export DATABASE_DSN='mgmt:password@tcp(localhost:3306)/mgmt_service'
export API_KEY_PEPPER='at-least-32-random-characters-change-this'
export IAM_TRUSTED_PROXY_TOKEN='at-least-32-random-characters-change-this'
go run ./cmd/migrate
go run ./cmd/mgmt-service
```

The service listens on `:8080` by default. The OpenAPI document is available at `/openapi.yaml`.
The JetBrains HTTP requests are in `requests/mgmt-service.http`; put `proxyToken` in the ignored
`http-client.private.env.json` file.

## Existing namespace binding

Bind existing namespaces before their first IAM login. Both namespace values may be the same for
an existing primary user:

```bash
go run ./cmd/mgmtctl bind-namespace \
  --iam-domain-id domain-id \
  --iam-user-id user-id \
  --iam-user-name user-name \
  --account-namespace ns-existing-account \
  --namespace ns-existing-user
```

The command is idempotent for the same mapping and refuses to overwrite a different existing
binding. It only changes the management database; existing Relay Controller tunnel and billing data
is not copied.

## Database migrations

SQL migrations use `golang-migrate`. Run migrations as a deployment step before starting service
instances. Released migrations are immutable; schema corrections use the next version.

```bash
go run ./cmd/migrate
```

## Checks

```bash
go test ./...
go vet ./...
go build ./cmd/...
```
