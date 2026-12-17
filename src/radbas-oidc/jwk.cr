# :nodoc:
# A public key from the provider's JWK set (RFC 7517), with the members this library uses.
class Radbas::OIDC::JWK
  include JSON::Serializable

  getter kty : String
  getter kid : String?
  getter alg : String?
  getter use : String?
  getter key_ops : Array(String)?
  getter crv : String?
  getter n : String?
  getter e : String?
  getter x : String?
  getter y : String?

  @[JSON::Field(ignore: true)]
  @public_key : JWS::PublicKey?

  # *raw* as a key, or `nil` if its members don't have the types this library expects.
  def self.parse?(raw : JSON::Any) : JWK?
    from_json(raw.to_json)
  rescue JSON::ParseException
  end

  # The key, for an RSA key or an EC key on P-256 or P-384. Raises `JWS::Error` for others, and for
  # missing or malformed members.
  def public_key : JWS::PublicKey
    @public_key ||=
      case kty
      when "RSA" then JWS::PublicKey.rsa(member(n, "n"), member(e, "e"))
      when "EC"  then JWS::PublicKey.ec(crv || "", member(x, "x"), member(y, "y"))
      else            raise JWS::Error.new("unsupported key type #{kty.inspect}")
      end
  end

  private def member(value : String?, name : String) : Bytes
    JWS.base64url(value || raise JWS::Error.new("the #{kty} key #{kid.inspect} has no #{name}"))
  end
end

# :nodoc:
# A JWK set. Keys whose members don't parse are left out, as RFC 7517, section 5, asks.
struct Radbas::OIDC::JWKSet
  getter keys : Array(JWK)

  def initialize(@keys : Array(JWK))
  end

  def self.new(pull : JSON::PullParser) : self
    keys = nil
    pull.read_object do |key|
      if key == "keys"
        keys = Array(JSON::Any).new(pull).compact_map { |raw| JWK.parse?(raw) }
      else
        pull.skip
      end
    end
    new(keys || raise JSON::ParseException.new("no keys", *pull.location))
  end
end
