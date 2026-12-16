# Client registration

STS exposes a client registration API on its public listener, used by
`sts-operator` (or any configured registrator) to manage workload clients and
their authorization policies. It borrows concepts from
[RFC 7591](https://www.rfc-editor.org/rfc/rfc7591.html) but is not a full
RFC 7591/7592 implementation.

## Endpoints

| Method | Path | Behavior |
|--------|------|----------|
| `POST` | `/v1/registration/client` | Create or replace a client (`200 OK`). |
| `DELETE` | `/v1/registration/client/{id}` | Delete a client and its policies (`204 No Content`, idempotent). |

## Authentication

Send `Authorization: Bearer <token>` with every request. STS validates the token
against the `registrator` entry in `authorizationServer.environments[]`
(see [Configuration](configuration.md#client-authentication-modes)):

- `iss` matches the `workload`-mode issuer referenced by `registrator.issuerRef`.
- `sub` matches `registrator.subject`.
- `aud` is solely the issuer's `expectedAudience` (default `nais`).
- `iat` and `exp` are valid (1 minute clock skew allowed) and `exp - iat` does
  not exceed `maxTokenLifetime` + 1 minute.

A registrator can only register or delete clients in its own environment.

## Software statement

`POST /v1/registration/client` accepts a signed JWT
([software statement](https://www.rfc-editor.org/rfc/rfc7591.html#section-2.3))
whose `kid` matches a key published at `registratorJwksUri` (see
[Registrator JWKS](architecture.md#registrator-jwks)) and whose `alg`
matches `registrator.signingAlg`.

### Claims

```json
{
  "client": {
    "namespace": "namespace1",
    "name": "my-workload"
  },
  "authorization_policy": {
    "allow_all": false,
    "clients": [
      {
        "namespace": "namespace2",
        "name": "consumer",
        "roles": ["reader"]
      }
    ],
    "allowed_impersonators": ["person-123"]
  }
}
```

| Claim | Description |
|-------|-------------|
| `client.namespace`, `client.name` | Workload namespace and service account name. STS prefixes the registrator's environment to form the client ID (e.g. `env1:namespace1:my-workload`). |
| `authorization_policy.allow_all` | When `true`, allows any registered client to request tokens for this target (without roles). |
| `authorization_policy.clients[]` | Explicit consumer allowlist (`namespace`, `name`, optional `roles`). Consumers are environment-agnostic: STS expands each entry across all configured environments, even if the consumer isn't registered yet. |
| `authorization_policy.allowed_impersonators` | Subjects permitted to impersonate this client via an `impersonation`-mode issuer trusted by the client's environment. |

**Precedence and defaults:**
- Omitting `authorization_policy` (or leaving `allow_all: false` and `clients`
  empty) denies all callers.
- A matching `clients[]` entry grants access along with its `roles` (which
  appear in `urn:nais:roles`; omit `roles` or pass `[]` for no roles claim).
- `allow_all: true` grants access without roles; if a caller also matches a
  `clients[]` entry, it receives that entry's roles.
- An absent or empty `allowed_impersonators` list denies impersonation.

## Create or replace a client

```http
POST /v1/registration/client HTTP/1.1
Authorization: Bearer <registrator token>
Content-Type: application/json

{
  "software_statement": "<signed JWT>"
}
```

Response (`200 OK`):

```json
{
  "client_id": "env1:namespace1:my-workload",
  "software_statement": "<signed JWT>",
  "changed": true
}
```

`changed` is `false` when the stored client and policies already matched the
request. Repeated `POST` calls replace the client's entire policy set
atomically in one transaction (omitting `authorization_policy` clears all
policies).

## Delete a client

```http
DELETE /v1/registration/client/env1:namespace1:my-workload HTTP/1.1
Authorization: Bearer <registrator token>
```

Returns `204 No Content` whether the client existed or was already absent, and
deletes all authorization policies owned by that client.

## Errors

Errors follow [RFC 6749, section 5.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.2):

```json
{
  "error": "invalid_software_statement",
  "error_description": "software statement is invalid: invalid signature"
}
```

| Status | `error` | Cause |
|--------|---------|-------|
| 400 | `invalid_request` | Invalid client ID in path, or request body too large. |
| 400 | `invalid_client_metadata` | Malformed JSON body, or registration conflicts with an existing client. |
| 400 | `invalid_software_statement` | Invalid JWT signature or claim contents. |
| 400 | `unauthorized_client` | Client belongs to another environment's issuer. |
| 401 | `invalid_token` | Registrator bearer token authentication failed. |
| 415 | `invalid_request` | `Content-Type` is not `application/json`. |
| 500 | `server_error` | Internal server error. |

## Go client

If you are building a registrator in Go, use the standalone
[`sts-authserver/api`](../sts-authserver/api/) module (`github.com/nais/sts/api`),
which is the same client used by `sts-operator`:

- `NewRegistrationClient(issuer, authTokenCallback, opts...)` generates an
  in-memory ES256 signing key pair and configures bearer token retrieval (use
  `TokenFromFile` to read a rotating token file).
- `Register(ctx, SoftwareStatement)` signs the software statement and submits
  it to `/v1/registration/client`; `Delete(ctx, clientID)` deletes a client.
- `PublicKeySet()` and `PublicKeySetHandler` expose the public signing key for
  your `/jwks` endpoint.
- `FetchSTSMetadata(ctx)` fetches the authserver's discovery document.
