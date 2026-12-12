# What an authorization request sent, kept by the application until the callback: `state` against
# CSRF, `nonce` against ID token replay, and the PKCE `verifier` against code injection.
#
# Every value is random by default. Keep the request where only this user agent can return it,
# e.g. in a short-lived HttpOnly cookie: it is `JSON::Serializable`.
struct Radbas::OIDC::AuthorizationRequest
  include JSON::Serializable

  getter state : String
  getter nonce : String
  getter verifier : String

  def initialize(
    @state : String = OIDC.random_token,
    @nonce : String = OIDC.random_token,
    @verifier : String = PKCE.verifier,
  )
  end
end
