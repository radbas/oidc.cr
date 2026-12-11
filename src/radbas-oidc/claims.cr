# The verified claims of an ID token.
struct Radbas::OIDC::Claims
  # Every claim, as the provider sent it.
  getter raw : JSON::Any

  def initialize(@raw : JSON::Any)
  end

  # The `iss` claim.
  def issuer : String
    @raw["iss"].as_s
  end

  # The `sub` claim: the user's id at the issuer, which never changes.
  def subject : String
    @raw["sub"].as_s
  end

  # The `email` claim, if there is one.
  def email : String?
    string("email")
  end

  # Whether the provider says it verified `email`. A missing claim counts as false. Some providers
  # send the string `"true"`, which counts too.
  def email_verified? : Bool
    value = @raw["email_verified"]?.try(&.raw)
    value == true || value == "true"
  end

  # The `name` claim, if there is one.
  def name : String?
    string("name")
  end

  private def string(claim : String) : String?
    @raw[claim]?.try(&.as_s?)
  end
end
