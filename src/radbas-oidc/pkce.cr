# Proof Key for Code Exchange (RFC 7636), with the method `S256` only.
module Radbas::OIDC::PKCE
  extend self

  # A new code verifier: 256 random bits in base64url, 43 characters.
  def verifier : String
    OIDC.random_token
  end

  # The `S256` challenge of *verifier*: its SHA-256 in base64url, without padding.
  def challenge(verifier : String) : String
    Base64.urlsafe_encode(Digest::SHA256.digest(verifier), padding: false)
  end
end
