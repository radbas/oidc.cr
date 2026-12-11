require "base64"
require "crypto/subtle"
require "digest/sha256"
require "http/client"
require "json"
require "oauth2"
require "jwt"
require "jwt/jwks/jwk"

# An OpenID Connect client for the authorization code flow with PKCE.
#
# `Provider` discovers the provider, builds the authorization URI, exchanges the code and returns
# the verified claims of the ID token. Linking the claims to an account is up to the application.
module Radbas::OIDC
  VERSION = "0.1.0"

  # Random bytes in a token from `.random_token`.
  TOKEN_BYTES = 32

  # A random token for `state` or the nonce: 256 bits in base64url, without padding.
  def self.random_token : String
    Base64.urlsafe_encode(Random::Secure.random_bytes(TOKEN_BYTES), padding: false)
  end
end

require "./radbas-oidc/*"
