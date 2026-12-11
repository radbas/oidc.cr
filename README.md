# OIDC.cr

[![CI](https://github.com/radbas/oidc.cr/actions/workflows/ci.yml/badge.svg)](https://github.com/radbas/oidc.cr/actions/workflows/ci.yml)

OpenID Connect client for Crystal: the authorization code flow with PKCE, against any provider (Microsoft Entra ID, Google, Keycloak, Zitadel, Pocket ID, Authentik, …). It discovers the provider, builds the authorization URI, exchanges the code and returns the verified claims of the ID token. What the claims mean for your accounts is up to you.

It builds on the standard library's `OAuth2::Client` and on [crystal-community/jwt](https://github.com/crystal-community/jwt).

## Installation

1. Add the dependency to your `shard.yml`:

   ```yaml
   dependencies:
     radbas-oidc:
       github: radbas/oidc.cr
       version: ~> 0.1
   ```

2. Run `shards install`

## Usage

```crystal
require "radbas-oidc"

provider = Radbas::OIDC::Provider.new(
  issuer: "https://login.example.com",
  client_id: "my-app",
  client_secret: ENV["OIDC_CLIENT_SECRET"],
  redirect_uri: "https://app.example.com/auth/callback",
  scopes: "openid email profile", # the default
)

# 1. Start the login. Keep state, nonce and verifier until the callback, e.g. in a short-lived
#    HttpOnly cookie, and send the user to the provider.
state = Radbas::OIDC.random_token
nonce = Radbas::OIDC.random_token
verifier = Radbas::OIDC::PKCE.verifier
redirect_to provider.authorize_uri(state, nonce, verifier)

# 2. The callback: compare `state` with the kept one (in constant time), then exchange the code.
claims = provider.exchange(params["code"], verifier, nonce)
claims.issuer          # => "https://login.example.com"
claims.subject         # => "248289761001", stable per issuer: link accounts by issuer and subject
claims.email           # => "ada@example.com"
claims.email_verified? # => true, false if the claim is missing
claims.name            # => "Ada Lovelace"
claims.raw             # => every claim, as JSON::Any
```

### Behavior

- **Discovery** (`<issuer>/.well-known/openid-configuration`) happens on first use and is cached, so your application starts while the provider is down. A failed discovery is tried again on the next call. The `issuer` in the document must equal the configured one exactly, trailing slash included.
- **Keys** come from the provider's `jwks_uri` and are cached. A token that names an unknown key fetches the key set again (key rotation), at most once per minute.
- **The client authenticates** at the token endpoint with `client_secret_basic`, or with `client_secret_post` if that is all the provider offers.
- **ID tokens are verified** as OpenID Connect Core 1.0, section 3.1.3.7, asks:
  - The algorithm must be RS256, RS384, RS512, ES256 or ES384, and one the provider names in `id_token_signing_alg_values_supported`. `none` and the HMAC algorithms are never accepted, which also rules out alg confusion with a public key.
  - The key is found by `kid` (without one, the only key that fits), and its type and curve must fit the algorithm.
  - `iss` must equal the issuer, `aud` must contain the client id, and `azp` must be the client id if there are several audiences or `azp` is present. `sub` and `nonce` must be present, and the nonce must match.
  - `exp` must lie in the future, and `iat` and `nbf`, if present, not, each with 60 seconds of leeway.
- **Errors** are subclasses of `Radbas::OIDC::Error`:
  - `VerificationError`: the login was refused. The provider refused the code (`invalid_grant`, e.g. a wrong PKCE verifier or a used code), or the ID token failed verification.
  - `ProviderError`: the provider couldn't be reached or answered badly. `DiscoveryError` is one of them.
- A `Provider` can be shared between fibers and threads.
- HTTP requests to the provider time out after 5 seconds connecting and 10 seconds reading.

## Development

```sh
shards install
mkdir -p bin && crystal build -o bin/ameba lib/ameba/bin/ameba.cr
crystal spec
crystal tool format --check
bin/ameba
```

The specs run a fake provider on `127.0.0.1`. Their test keys are in `spec/fixtures`.

## Contributing

1. Fork it (<https://github.com/radbas/oidc.cr/fork>)
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Commit your changes (`git commit -am 'Add some feature'`)
4. Push to the branch (`git push origin my-new-feature`)
5. Create a new Pull Request

## Contributors

- [Johannes Rabausch](https://github.com/jrabausch) - creator and maintainer
