require "base64"
require "crypto/subtle"
require "digest/sha256"
require "http/client"
require "json"
require "openssl"

# An OpenID Connect client for the authorization code flow with PKCE.
#
# `Provider` discovers the provider, builds the authorization URI, exchanges the code and returns
# the verified claims of the ID token. Linking the claims to an account is up to the application.
module Radbas::OIDC
  VERSION = "0.4.0"

  # Random bytes in a token from `.random_token`.
  TOKEN_BYTES = 32

  # A random token for `state` or the nonce: 256 bits in base64url, without padding.
  def self.random_token : String
    Base64.urlsafe_encode(Random::Secure.random_bytes(TOKEN_BYTES), padding: false)
  end
end

# Not `spec.cr`: specs require it themselves.
require "./radbas-oidc/authorization_request"
require "./radbas-oidc/claims"
require "./radbas-oidc/error_response"
require "./radbas-oidc/errors"
require "./radbas-oidc/id_token_verifier"
require "./radbas-oidc/jws"
require "./radbas-oidc/login"
require "./radbas-oidc/metadata"
require "./radbas-oidc/pkce"
require "./radbas-oidc/provider"
require "./radbas-oidc/standard_claims"
require "./radbas-oidc/token_response"
require "./radbas-oidc/tokens"
require "./radbas-oidc/transport"
require "./radbas-oidc/user_info"
