# The part of a provider's discovery document (OpenID Connect Discovery 1.0, section 3) that the
# authorization code flow needs.
struct Radbas::OIDC::Metadata
  include JSON::Serializable

  getter issuer : String
  getter authorization_endpoint : String
  getter token_endpoint : String
  getter jwks_uri : String
  # Required by the specification. Every provider must support RS256, so it is the fallback.
  getter id_token_signing_alg_values_supported : Array(String) = ["RS256"]
  # Without it, the specification's default applies: `client_secret_basic`.
  getter token_endpoint_auth_methods_supported : Array(String) = ["client_secret_basic"]
end
