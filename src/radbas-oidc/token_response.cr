# :nodoc:
# A successful token response (RFC 6749, section 5.1), from which `Tokens` are made. Other
# parameters are ignored. A refresh may leave out the ID token (OpenID Connect Core 1.0,
# section 12.2) and the refresh token (RFC 6749, section 6).
struct Radbas::OIDC::TokenResponse
  include JSON::Serializable

  getter access_token : String
  getter token_type : String
  getter id_token : String?
  @[JSON::Field(converter: Radbas::OIDC::Tokens::Seconds)]
  getter expires_in : Int64?
  getter refresh_token : String?
  getter scope : String?

  # The tokens, received at *now*. What a refresh leaves out, the ID token, the refresh token and
  # the scope, is kept from *previous*. Raises `ProviderError` without an ID token.
  def to_tokens(now : Time, previous : Tokens? = nil) : Tokens
    id_token = @id_token || previous.try(&.id_token) || raise ProviderError.new("the token response has no ID token")
    Tokens.new(
      access_token: @access_token,
      token_type: @token_type,
      id_token: id_token,
      expires_in: @expires_in,
      expires_at: expires_at(now),
      refresh_token: @refresh_token || previous.try(&.refresh_token),
      scope: @scope || previous.try(&.scope),
    )
  end

  # When the access token expires: `expires_in` seconds after *now*. Nil without a usable lifetime.
  private def expires_at(now : Time) : Time?
    expires_in = @expires_in
    return unless expires_in && expires_in >= 0
    now + expires_in.seconds
  rescue OverflowError | ArgumentError
    nil # beyond what a Time holds
  end
end
