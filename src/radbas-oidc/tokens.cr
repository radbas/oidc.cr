# A successful token response (RFC 6749, section 5.1, and OpenID Connect Core 1.0, section 3.1.3.3).
struct Radbas::OIDC::Tokens
  include JSON::Serializable

  # Reads `expires_in` as a number or, as some providers send it, a numeric string.
  module Seconds
    def self.from_json(pull : JSON::PullParser) : Int64?
      case pull.kind
      when .int?    then pull.read_int
      when .float?  then pull.read_float.to_i64!
      when .string? then pull.read_string.to_i64?
      else               pull.skip
      end
    end

    def self.to_json(value : Int64, json : JSON::Builder) : Nil
      json.number(value)
    end
  end

  getter access_token : String
  # `Bearer`, as `Provider#exchange` checks.
  getter token_type : String
  # The ID token as received. Its verified claims are `Login#claims`.
  getter id_token : String
  # The lifetime of the access token in seconds, if the provider says.
  @[JSON::Field(converter: Radbas::OIDC::Tokens::Seconds)]
  getter expires_in : Int64?
  getter refresh_token : String?
  # The granted scopes, if the provider says. Space-separated.
  getter scope : String?
end
