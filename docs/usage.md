# Client usage

STS only supports [RFC 8693 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)
(`urn:ietf:params:oauth:grant-type:token-exchange`). A registered client
authenticates with its workload identity token, supplies a subject token, and
receives a short-lived access token scoped to one target audience.

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/.well-known/oauth-authorization-server` | OAuth discovery metadata (token endpoint, grants, JWKS URI). |
| `GET` | `/jwks` | Public keys for verifying STS-signed tokens. |
| `POST` | `/token` | Form-encoded token exchange endpoint. |

## Token exchange

### Request

```http
POST /token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&
client_assertion=<projected-service-account-token>&
audience=env1%3Anamespace1%3Atarget&
subject_token=<subject-JWT>&
subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt&
requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token
```

*(Line breaks are for readability; send all form parameters on one line.)*

| Parameter | Description |
|-----------|-------------|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `client_assertion_type` | `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` |
| `client_assertion` | Caller's projected Kubernetes service account token (or an impersonation-mode assertion). |
| `audience` | Single target client ID whose authorization policy allows the caller (e.g. `env1:namespace1:target`). |
| `subject_token` | JWT to exchange — from a trusted Kubernetes issuer, a configured `externalIssuers` entry, or a prior STS exchange. |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:jwt` |
| `requested_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `client_id` | Required only in `impersonation` mode (ignored in `workload` mode). |

### Response

```json
{
  "access_token": "<signed-STS-JWT>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 900
}
```

### Issued token claims

Assuming `https://identity.example.com` is configured under `externalIssuers`
with alias `identity`, exchanging a subject token produces:

<table>
<thead><tr><th>Subject token</th><th>Exchanged token</th></tr></thead>
<tbody><tr><td><pre><code>{
  "iss": "https://identity.example.com",
  "sub": "user-123",
  "department": "finance",
  "aud": ["external-service"],
  "jti": "b23c5d67-8901-4efa-9bcd-2345678901bc",
  "iat": 1789999700,
  "nbf": 1789999700,
  "exp": 1790000600
}</code></pre></td><td><pre><code>{
  "iss": "https://sts.example.com",
  "sub": "user-123",
  "department": "finance",
  "aud": ["env1:namespace1:target"],
  "client_id": "env1:namespace1:my-workload",
  "jti": "a12b4c56-7890-4def-8abc-1234567890ab",
  "iat": 1790000000,
  "nbf": 1790000000,
  "exp": 1790000900,
  "urn:nais:roles": ["reader"],
  "urn:nais:idp": "https://identity.example.com",
  "urn:nais:idp_alias": "identity",
  "urn:nais:call_chain": ["env1:namespace1:my-workload"]
}</code></pre></td></tr></tbody>
</table>

STS copies claims from the subject token (such as `sub` and custom claims like
`department`) and sets or overrides:

| Claim | Value |
|-------|-------|
| `iss` | STS issuer URL. |
| `aud` | Requested target client ID. |
| `client_id` | Authenticated requesting client ID. |
| `jti`, `iat`, `nbf`, `exp` | Fresh token ID and validity timestamps. |
| `urn:nais:roles` | Roles granted by the target's policy for this caller (omitted if none). |
| `urn:nais:idp`, `urn:nais:idp_alias` | Original subject-token issuer URL and its configured alias; preserved across chained STS exchanges. |
| `urn:nais:call_chain` | Client IDs that performed each exchange, oldest first. External `urn:nais:call_chain` values are ignored. |
| `urn:nais:impersonator` | `{"issuer", "subject"}` when an exchange started in impersonation mode; preserved on chained exchanges, stripped otherwise. |

STS does not modify `act` (reserved in RFC 8693 for `actor_token` delegation).

## Validating tokens at the target

A target service receiving an STS token should verify the signature against
`jwks_uri` (from discovery) and check `iss`, `exp`, and `aud` (matching its own
client ID):

- **Workload authorization:** Matching `aud` already confirms that STS
  authenticated the caller and checked your authorization policy. Use
  `urn:nais:roles` for fine-grained permissions. If you also need to know
  *which* workload called you or inspect the request path, use `client_id` and
  `urn:nais:call_chain` — STS authenticated every client in that chain.
- **Subject context (`sub`, `urn:nais:idp`, `urn:nais:idp_alias`, and other
  copied claims):** Use these to identify the end-user or original subject being
  acted on behalf of (for user-scoped data access, distinguishing the
  originating IdP via `urn:nais:idp_alias`, or audit logging). Do not use them
  to authorize the calling workload: STS verifies that a trusted issuer signed
  the subject token, not that it originally belonged to the requesting client.

## Common flows

### Workload-to-workload (no user context)

Pass the workload's own projected service account token as both
`client_assertion` and `subject_token`. STS verifies that both tokens share the
same `(iss, sub)` identity and sets `urn:nais:idp_alias` to the cluster issuer's
alias (default `kubernetes`).

### Chained exchange

When `env1:namespace1:target` calls `env1:namespace1:next-target`, it submits
the STS token it received as `subject_token` (its own client ID must appear in
that token's `aud`). STS preserves `sub`, `urn:nais:idp`, `urn:nais:idp_alias`,
and any `urn:nais:impersonator`, replaces `aud` and `urn:nais:roles` for the new
target, and appends the caller to `urn:nais:call_chain`:

```json
"client_id": "env1:namespace1:target",
"aud": ["env1:namespace1:next-target"],
"urn:nais:roles": ["writer"],
"urn:nais:call_chain": ["env1:namespace1:my-workload", "env1:namespace1:target"]
```

`urn:nais:call_chain` is preserved for auditing and target-side checks; STS
evaluates authorization policies only against the immediate `client_id`.

### Impersonation

When a principal authenticates with an `impersonation`-mode issuer, they pass
`client_id` for the workload they are acting as. That workload's
`OAuthImpersonation` (or `allowed_impersonators` policy) must list the
principal's subject, and `subject_token` must not be an STS-issued token
(impersonation can only start a call chain).

The issued token includes `"urn:nais:impersonator": {"issuer": "...", "subject": "..."}`
and places the impersonated workload at `urn:nais:call_chain[0]`.

## Obtaining a workload identity token

Nais `Application` and `NaisJob` workloads receive a projected service account
token automatically at `NAIS_SERVICE_ACCOUNT_TOKEN_PATH`.

For plain Kubernetes pods, mount a projected token whose `audience` matches the
cluster issuer's `expectedAudience` (default `nais`) and whose
`expirationSeconds` is within `maxTokenLifetime` (default `1h`):

```yaml
volumes:
  - name: nais-token
    projected:
      sources:
        - serviceAccountToken:
            path: token
            audience: nais
            expirationSeconds: 600
```

## Errors

Errors follow [RFC 6749, section 5.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.2)
with status `400` unless noted (`415` for non-form content types, `500` for
internal errors; request bodies are capped at 64 KiB):

| `error` | Cause |
|---------|-------|
| `invalid_request` | Missing or invalid parameter (e.g. bad subject token, oversized body). |
| `unsupported_grant_type` | Grant type is not token exchange. |
| `invalid_client` | Invalid `client_assertion` or unknown client. |
| `invalid_target` | Unknown target or caller not permitted by target's policy. |
| `server_error` | Internal error (`500`). |
