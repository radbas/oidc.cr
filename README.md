# OIDC.cr

[![CI](https://github.com/radbas/oidc.cr/actions/workflows/ci.yml/badge.svg)](https://github.com/radbas/oidc.cr/actions/workflows/ci.yml)

OpenID Connect client for Crystal: the authorization code flow with PKCE, against any provider (Microsoft Entra ID, Google, Keycloak, Zitadel, Pocket ID, Authentik, …). It discovers the provider, builds the authorization URI, checks the callback, exchanges the code and returns the verified claims of the ID token along with the tokens. What the claims mean for your accounts is up to you.

It has no dependencies beyond the standard library: ID token signatures are verified with the OpenSSL library that Crystal links anyway.

## Installation

1. Add the dependency to your `shard.yml`:

   ```yaml
   dependencies:
     radbas-oidc:
       github: radbas/oidc.cr
       version: ~> 0.4
   ```

2. Run `shards install`

## Usage

```crystal
require "radbas-oidc"

provider = Radbas::OIDC::Provider.new(
  issuer: "https://login.example.com",
  client_id: "my-app",
  client_secret: ENV["OIDC_CLIENT_SECRET"], # nil for a public client (PKCE only)
  redirect_uri: "https://app.example.com/auth/callback",
  scopes: "openid email profile", # the default
)

# 1. Start the login. The request holds a random state, nonce and PKCE verifier. Keep it until
#    the callback, e.g. as JSON in a short-lived HttpOnly cookie, and send the user to the provider.
request = Radbas::OIDC::AuthorizationRequest.new
cookies["oidc"] = request.to_json
redirect_to provider.authorize_uri(request) # an encoded URI; `#to_s` if you need a String
# Further parameters are optional, as a Hash, URI::Params or other pairs of strings, e.g. to skip
# AWS Cognito's login page:
# provider.authorize_uri(request, {"identity_provider" => "Google", "lang" => "de"})

# 2. The callback: pass its query and the kept request. This checks `iss` and `state`, raises for an
#    error response, exchanges the code and verifies the ID token.
request = Radbas::OIDC::AuthorizationRequest.from_json(cookies["oidc"])
login = provider.callback(query_params, request)

claims = login.claims
claims.issuer          # => "https://login.example.com"
claims.subject         # => "248289761001", stable per issuer: link accounts by issuer and subject
claims.email           # => "john@example.com"
claims.email_verified? # => true, false if the claim is missing
claims.name            # => "John Doe"
claims.raw             # => every claim, as JSON::Any

tokens = login.tokens
tokens.access_token  # e.g. for the UserInfo endpoint or an API
tokens.refresh_token # => String?
tokens.expires_in    # => Int64?, in seconds
tokens.expires_at    # => Time?, when the access token expires

# 3. Optional: more claims from the UserInfo endpoint, for the same user.
info = provider.userinfo(login)
info.subject # => "248289761001", the ID token's
info.email   # => "john@example.com"
info.raw     # => every claim, as JSON::Any

# 4. Optional: new tokens with the refresh token, e.g. once `tokens.expires_at` has passed. Keep
#    the returned login in place of the old one: its refresh token may be a new one.
login = provider.refresh(login)

# 5. Optional: log out at the provider too. Nil if it has no `end_session_endpoint`.
redirect_to provider.logout_uri(login.tokens.id_token, "https://app.example.com/") || "/"
# Cognito takes its own `logout_uri` instead (an allowed sign-out URL of the app client):
# provider.logout_uri(extra: {"logout_uri" => "https://app.example.com/"})
```

### Behavior

- **Discovery** (`<issuer>/.well-known/openid-configuration`) happens on first use and is cached, so your application starts while the provider is down. A failed discovery is tried again on the next call. The `issuer` in the document must equal the configured one exactly, trailing slash included. If the provider lists `code_challenge_methods_supported`, the list must include `S256`.
- **HTTPS** is required for the issuer and every endpoint. Plain http is allowed only on `localhost`, `127.0.0.1` and `[::1]`, for development.
- **Keys** come from the provider's `jwks_uri` and are cached for at most an hour, so a key the provider withdraws stops being trusted. A token that names an unknown key fetches the key set again (key rotation), at most once every 10 seconds.
- **The callback** is checked before the code is exchanged:
  - `iss` must be the issuer if present, and is required if the provider says it sends it (RFC 9207, against mix-up attacks).
  - `state` must match the request's, compared in constant time.
  - An `error` response raises an `AuthorizationError` (RFC 6749, section 4.1.2.1).
- **The client authenticates** at the token endpoint with `client_secret_basic` (credentials form-urlencoded as RFC 6749, section 2.3.1, requires), with `client_secret_post` if that is all the provider offers, or, without a secret, as a public client (`none`). The token response's `token_type` must be `Bearer`.
- **ID tokens are verified** as OpenID Connect Core 1.0, section 3.1.3.7, asks:
  - The algorithm must be RS256, RS384, RS512, ES256 or ES384, and one the provider names in `id_token_signing_alg_values_supported`. `none` and the HMAC algorithms are never accepted, which also rules out alg confusion with a public key. Tokens with critical header parameters (`crit`) are refused.
  - The key is found by `kid` (without one, the only key that fits), and its type, curve, `use` and `key_ops` must fit the algorithm.
  - `iss` must equal the issuer, and `aud` must contain the client id. Further audiences are accepted only if `azp` is the client id, and an `azp` must always be the client id. This is stricter than errata set 2, which leaves `azp` to extensions. `sub` and `nonce` must be present, and the nonce must match.
  - `exp` must lie in the future. `iat` must be present and not lie in the future, nor `nbf` if present. Each check allows 60 seconds of leeway.
- **Refresh** (`#refresh`) uses the `refresh_token` grant (RFC 6749, section 6), with the same client authentication and without `scope`, so the original grant applies. A new refresh token replaces the old one; without one, the old one is kept. A new ID token is verified like the first, except that it needs no nonce, and its `sub`, `aud` and `azp` must be those of the login (OpenID Connect Core 1.0, section 12.2). Without one, the login's ID token and claims are kept.
- **Expiry**: `Tokens#expires_at` is `expires_in` after the tokens were received. A provider's own `expires_at` is ignored.
- **Logout** (`#logout_uri`) follows OpenID Connect RP-Initiated Logout 1.0: the `end_session_endpoint` with `client_id` and, if given, `id_token_hint`, `post_logout_redirect_uri` and `state`. Whether it honors the redirect is up to the provider and the registered URIs.
- **UserInfo** (`#userinfo`) sends the access token as a Bearer header. The response's `sub` must equal the ID token's (OpenID Connect Core 1.0, section 5.3.2). Signed or encrypted responses (`application/jwt`) are not supported.
- **Errors** are subclasses of `Radbas::OIDC::Error`:
  - `VerificationError`: the login was refused. The callback doesn't belong to the request, the provider refused the code or the refresh token (`invalid_grant`, e.g. a wrong PKCE verifier, a used code, or an expired refresh token: log in again), or the ID token failed verification.
    - `AuthorizationError`: the provider answered with an error. `#error` is its code, e.g. `access_denied` when the user declined; `#description` is for developers, not users.
  - `ProviderError`: the provider couldn't be reached or answered badly. `DiscoveryError` is one of them.
- A `Provider` can be shared between fibers and threads. Its `inspect` leaves out the client secret.
- HTTP requests to the provider time out after 5 seconds connecting and 10 seconds reading.

## Testing

`Radbas::OIDC::FakeProvider` is a `Provider` for your specs that answers itself instead of over the network, so they run the real checks of the callback without a provider. Require it in your spec helper:

```crystal
require "radbas-oidc/spec"

provider = Radbas::OIDC::FakeProvider.new # or with issuer:, client_id:, redirect_uri:
provider.subject = "john"
provider.email = "john@example.com"
provider.email_verified = true
provider.claims = {"name" => JSON::Any.new("John Doe")} # further claims, merged into the defaults

# the application redirects to the authorization URI, which records the request ...
request = Radbas::OIDC::AuthorizationRequest.new
provider.authorize_uri(request)

# ... and the provider sends the user back with a code
params = URI::Params{"state" => request.state, "code" => provider.code(request.state)}
login = provider.callback(params, request)
login.claims.subject # => "john"

# a provider that is down: `discover` and `exchange` raise the error while it is set
provider.error = Radbas::OIDC::ProviderError.new("the provider is down")
```

- `#discover` returns fixed metadata: the authorization, token and JWKS endpoints under the issuer.
- `#exchange` takes each code once and checks the PKCE verifier and the nonce of its request. A used or unknown code or a wrong verifier raises `VerificationError` (`invalid_grant`), as does a wrong nonce.
- The claims are `iss`, `sub`, `aud`, `nonce`, `email` (unless nil) and `email_verified`, then `#claims`, which replace them by name. The tokens are placeholders, without a refresh token.
- There is no UserInfo or end session endpoint: `#userinfo` raises `ProviderError`, `#logout_uri` returns nil.

## Development

```sh
shards install
mkdir -p bin && crystal build -o bin/ameba lib/ameba/bin/ameba.cr
crystal spec
crystal tool format --check
bin/ameba
```

The library's own specs run a fake provider over HTTP on `127.0.0.1`. Their test keys are in `spec/fixtures`.

[conformance/](conformance/README.md) has a relying party for the OpenID Foundation's conformance suite (the Basic and Config RP plans).

## Contributing

1. Fork it (<https://github.com/radbas/oidc.cr/fork>)
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Commit your changes (`git commit -am 'Add some feature'`)
4. Push to the branch (`git push origin my-new-feature`)
5. Create a new Pull Request

## Contributors

- [Johannes Rabausch](https://github.com/jrabausch) - creator and maintainer
