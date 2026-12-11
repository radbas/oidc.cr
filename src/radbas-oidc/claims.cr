require "./standard_claims"

# The verified claims of an ID token.
struct Radbas::OIDC::Claims
  include StandardClaims

  getter raw : JSON::Any

  def initialize(@raw : JSON::Any)
  end

  # The `iss` claim.
  def issuer : String
    @raw["iss"].as_s
  end
end
