require "./standard_claims"

# The claims from the provider's UserInfo endpoint (OpenID Connect Core 1.0, section 5.3), whose
# `sub` matches the ID token's. Unlike `Claims`, they are not signed: the provider vouches for them
# over TLS.
struct Radbas::OIDC::UserInfo
  include StandardClaims

  getter raw : JSON::Any

  def initialize(@raw : JSON::Any)
  end
end
