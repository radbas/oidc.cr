# :nodoc:
# A JWK set. Keys whose members don't parse are left out, as RFC 7517, section 5, asks.
struct Radbas::OIDC::JWS::JWKSet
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
