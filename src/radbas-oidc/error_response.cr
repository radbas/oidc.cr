# :nodoc:
# An OAuth 2.0 error response (RFC 6749, section 5.2).
struct Radbas::OIDC::ErrorResponse
  include JSON::Serializable

  getter error : String
  getter error_description : String?

  def self.parse?(body : String) : self?
    from_json(body)
  rescue JSON::ParseException
    nil
  end

  def to_s(io : IO) : Nil
    io << @error
    @error_description.try { |description| io << ": " << description }
  end
end
