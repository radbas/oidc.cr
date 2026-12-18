require "../radbas-oidc"

# A `Provider` for specs that answers itself instead of over the network, so they run the real
# checks of `#callback`, without a provider, keys or signed tokens.
#
# Not required by `radbas-oidc`, add `require "radbas-oidc/spec"` to your spec helper.
#
# `#discover` returns fixed metadata: the authorization, token and JWKS endpoints under the issuer.
# `#authorize_uri` records what the request sent, as the provider's login page would. `#exchange`
# takes the code of a recorded request (`#code`) once, checks the PKCE verifier and the nonce
# against it, and returns a `Login` with the claims of `#subject`, `#email`, `#email_verified?`
# and `#claims`. With `#error` set, both raise it instead.
#
# ```
# provider = Radbas::OIDC::FakeProvider.new
# provider.email = "jane@example.com"
#
# request = Radbas::OIDC::AuthorizationRequest.new
# provider.authorize_uri(request) # what the application redirects to
#
# # the provider sends the user back with the code
# params = URI::Params{"state" => request.state, "code" => provider.code(request.state)}
# login = provider.callback(params, request)
# login.claims.email # => "jane@example.com"
#
# provider.error = Radbas::OIDC::ProviderError.new("down")
# provider.callback(params, request) # raises the error
# ```
#
# The tokens of a login are placeholders without a refresh token. `#userinfo` raises
# `ProviderError`, as the metadata name no UserInfo endpoint, and `#logout_uri` returns nil.
class Radbas::OIDC::FakeProvider < Radbas::OIDC::Provider
  DEFAULT_ISSUER       = "https://idp.example.com"
  DEFAULT_CLIENT_ID    = "client"
  DEFAULT_REDIRECT_URI = "https://app.example.com/callback"

  # What an authorization request sent.
  private record Request, nonce : String, challenge : String

  # The `sub` claim of the next login.
  property subject : String = "248289761001"
  # The `email` claim of the next login, left out if nil.
  property email : String? = "john@example.com"
  # The `email_verified` claim of the next login.
  property? email_verified : Bool = true
  # Further claims of the next login, e.g. `name`. They replace the ones above, and the defaults
  # `iss`, `aud` and `nonce`, of the same name.
  property claims : Hash(String, JSON::Any) = {} of String => JSON::Any
  # Raised by `#discover` and `#exchange` while set, e.g. a `ProviderError` for a provider that is
  # down.
  property error : Exception?

  @fake_metadata : Metadata
  @requests = {} of String => Request
  @requests_mutex = Mutex.new

  # A public client: there is no client secret to check.
  def initialize(
    issuer : String = DEFAULT_ISSUER,
    client_id : String = DEFAULT_CLIENT_ID,
    redirect_uri : String = DEFAULT_REDIRECT_URI,
    scopes : String = DEFAULT_SCOPES,
  )
    super(issuer, client_id, nil, redirect_uri, scopes)
    base = issuer.chomp('/')
    @fake_metadata = Metadata.from_json({
      "issuer"                 => issuer,
      "authorization_endpoint" => "#{base}/authorize",
      "token_endpoint"         => "#{base}/token",
      "jwks_uri"               => "#{base}/jwks",
    }.to_json)
  end

  # The fixed metadata. Raises `#error` if set.
  def discover : Metadata
    @error.try { |error| raise error }
    @fake_metadata
  end

  # The authorization URI, as `Provider#authorize_uri` builds it. Records the request's `nonce`
  # and challenge for its `state`, which `#code` turns into a code.
  def authorize_uri(request : AuthorizationRequest, extra : Enumerable({String, String})? = nil) : URI
    uri = super
    params = uri.query_params
    @requests_mutex.synchronize do
      @requests[params["state"]] = Request.new(params["nonce"], params["code_challenge"])
    end
    uri
  end

  # The code the provider sends back for the login with *state*. Valid once, and only if
  # `#authorize_uri` was called for *state*.
  def code(state : String) : String
    "code-#{state}"
  end

  # Takes *code* (see `#code`) and checks *verifier* against its challenge, then *nonce*: the
  # login with the claims of this provider. Raises `#error` if set.
  #
  # Raises `VerificationError` as a real provider would: for an unknown or used code or a wrong
  # verifier (`invalid_grant`), and for a wrong nonce.
  def exchange(code : String, verifier : String, nonce : String, now : Time = Time.utc) : Login
    @error.try { |error| raise error }
    request = take(code)
    unless request && request.challenge == PKCE.challenge(verifier)
      raise VerificationError.new("the provider refused the code: invalid_grant")
    end
    raise VerificationError.new("ID token: wrong nonce") unless request.nonce == nonce
    tokens = Tokens.new(access_token: "access-token", token_type: "Bearer", id_token: "id-token")
    Login.new(Claims.new(login_claims(nonce)), tokens)
  end

  # The request recorded for *code*, removed so the code can't be used again.
  private def take(code : String) : Request?
    return unless code.starts_with?("code-")
    @requests_mutex.synchronize { @requests.delete(code.lchop("code-")) }
  end

  private def login_claims(nonce : String) : JSON::Any
    claims = {
      "iss"            => JSON::Any.new(issuer),
      "sub"            => JSON::Any.new(@subject),
      "aud"            => JSON::Any.new(client_id),
      "nonce"          => JSON::Any.new(nonce),
      "email_verified" => JSON::Any.new(@email_verified),
    }
    @email.try { |email| claims["email"] = JSON::Any.new(email) }
    JSON::Any.new(claims.merge(@claims))
  end
end
