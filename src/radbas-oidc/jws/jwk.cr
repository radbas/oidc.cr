# :nodoc:
# A public key from the provider's JWK set (RFC 7517), with the members this library uses.
class Radbas::OIDC::JWS::JWK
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
  @public_key : PublicKey?

  # *raw* as a key, or `nil` if its members don't have the types this library expects.
  def self.parse?(raw : JSON::Any) : JWK?
    from_json(raw.to_json)
  rescue JSON::ParseException
  end

  # The key, for an RSA key or an EC key on P-256 or P-384. Raises `JWS::Error` for others, and for
  # missing or malformed members.
  def public_key : PublicKey
    @public_key ||=
      case kty
      when "RSA" then PublicKey.rsa(member(n, "n"), member(e, "e"))
      when "EC"  then PublicKey.ec(crv || "", member(x, "x"), member(y, "y"))
      else            raise Error.new("unsupported key type #{kty.inspect}")
      end
  end

  private def member(value : String?, name : String) : Bytes
    JWS.base64url(value || raise Error.new("the #{kty} key #{kid.inspect} has no #{name}"))
  end
end
