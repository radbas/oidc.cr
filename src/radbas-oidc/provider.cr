# An OpenID Connect provider, seen from one client: the authorization code flow with PKCE.
#
# ```
# provider = Radbas::OIDC::Provider.new(
#   issuer: "https://login.example.com",
#   client_id: "client",
#   client_secret: "secret",
#   redirect_uri: "https://app.example.com/auth/oidc/callback",
# )
#
# # start the login: keep the request until the callback
# request = Radbas::OIDC::AuthorizationRequest.new
# redirect_to provider.authorize_uri(request)
#
# # the callback: check the response and exchange the code
# login = provider.callback(query_params, request)
# login.claims.subject           # => "248289761001"
# provider.userinfo(login).email # => "john@example.com"
#
# # later: new tokens, and the logout at the provider
# login = provider.refresh(login)
# redirect_to provider.logout_uri(login.tokens.id_token, "https://app.example.com/") || "/"
# ```
#
# Discovery is lazy, on first use, and then cached, so an application starts while the provider
# is down. The key set is cached too (see `KeySet`). A `Provider` can be shared between fibers.
class Radbas::OIDC::Provider
  DEFAULT_SCOPES = "openid email profile"

  # The authorization request parameters that `#authorize_uri` sets itself.
  RESERVED_PARAMETERS = %w[response_type client_id redirect_uri scope state nonce code_challenge code_challenge_method]

  # The logout request parameters that `#logout_uri` sets itself.
  LOGOUT_PARAMETERS = %w[client_id id_token_hint post_logout_redirect_uri state]

  CONNECT_TIMEOUT = 5.seconds
  READ_TIMEOUT    = 10.seconds

  # Hosts that may be reached over plain http, for development.
  private LOOPBACK = {"localhost", "127.0.0.1", "::1"}

  getter issuer : String
  getter client_id : String
  getter redirect_uri : String
  # Space-separated, as sent in the authorization request.
  getter scopes : String

  @metadata : Metadata?
  @metadata_mutex = Mutex.new
  @verifier : IDTokenVerifier

  # *issuer* must be exactly the `iss` of the provider's tokens, with https (http only on a
  # loopback host). Without *client_secret*, the client is public and proves itself with PKCE
  # alone. *scopes* must include `openid`.
  def initialize(
    @issuer : String,
    @client_id : String,
    @client_secret : String?,
    @redirect_uri : String,
    @scopes : String = DEFAULT_SCOPES,
  )
    raise ArgumentError.new("scopes must include openid") unless @scopes.split.includes?("openid")
    raise ArgumentError.new("the issuer must use https: #{@issuer}") unless secure?(@issuer)
    @verifier = IDTokenVerifier.new(@issuer, @client_id)
  end

  # Without the client secret.
  def inspect(io : IO) : Nil
    io << "#<" << self.class << " issuer=" << @issuer.inspect << " client_id=" << @client_id.inspect << '>'
  end

  # :ditto:
  def pretty_print(pp) : Nil
    pp.text(inspect)
  end

  # The provider's discovery document, fetched on first use. Raises `DiscoveryError`; a failed
  # discovery is tried again on the next call.
  def discover : Metadata
    @metadata_mutex.synchronize { @metadata ||= fetch_metadata }
  end

  # Where to send the user to log in: the authorization endpoint with the `state`, `nonce` and
  # `S256` challenge of *request*. The `URI` is encoded; pass it on as a `URI`, e.g. to
  # `HTTP::Server::Response#redirect`, which would encode a `String` again, or use `#to_s`.
  #
  # *extra* adds further parameters, e.g. `prompt`, `login_hint` or a provider's own, such as
  # Cognito's `identity_provider`: a `Hash`, `URI::Params` or any other pairs of strings. They
  # can't replace the parameters of the flow itself (`RESERVED_PARAMETERS`), which raises
  # `ArgumentError`.
  def authorize_uri(request : AuthorizationRequest, extra : Enumerable({String, String})? = nil) : URI
    check_extra(extra, RESERVED_PARAMETERS, "the authorization request")
    endpoint_uri(discover.authorization_endpoint, extra) do |params|
      params["response_type"] = "code"
      params["client_id"] = @client_id
      params["redirect_uri"] = @redirect_uri
      params["scope"] = @scopes
      params["state"] = request.state
      params["nonce"] = request.nonce
      params["code_challenge"] = PKCE.challenge(request.verifier)
      params["code_challenge_method"] = "S256"
    end
  end

  # Where to send the user to log out at the provider (OpenID Connect RP-Initiated Logout 1.0):
  # its `end_session_endpoint` with the client id and the given parameters.
  #
  # *id_token_hint* is recommended, e.g. `login.tokens.id_token`. The provider sends the user back
  # to *post_logout_redirect_uri*, with *state*, only if the client registered it. *extra* adds
  # further parameters, e.g. `logout_hint`, `ui_locales` or a provider's own, such as Cognito's
  # `logout_uri`; they can't replace the ones above (`LOGOUT_PARAMETERS`), which raises
  # `ArgumentError`.
  #
  # Nil if the provider names no end session endpoint: then the user can only be logged out of the
  # application.
  def logout_uri(
    id_token_hint : String? = nil,
    post_logout_redirect_uri : String? = nil,
    state : String? = nil,
    extra : Enumerable({String, String})? = nil,
  ) : URI?
    check_extra(extra, LOGOUT_PARAMETERS, "the logout request")
    url = discover.end_session_endpoint || return
    endpoint_uri(url, extra) do |params|
      params["client_id"] = @client_id
      id_token_hint.try { |value| params["id_token_hint"] = value }
      post_logout_redirect_uri.try { |value| params["post_logout_redirect_uri"] = value }
      state.try { |value| params["state"] = value }
    end
  end

  # Handles the redirect back from the provider: *params* is the query of the request to
  # `#redirect_uri`, *request* the one given to `#authorize_uri`. Checks that the response comes
  # from this provider (RFC 9207) and belongs to *request* (`state`), then exchanges the code.
  #
  # Raises `AuthorizationError` if the provider answered with an error, e.g. `access_denied`,
  # `VerificationError` if the response doesn't fit, and what `#exchange` raises.
  def callback(params : URI::Params, request : AuthorizationRequest, now : Time = Time.utc) : Login
    check_response_issuer(params["iss"]?)
    unless Crypto::Subtle.constant_time_compare(params["state"]? || "", request.state)
      invalid_callback("wrong state")
    end
    if error = params["error"]?
      raise AuthorizationError.new(error, params["error_description"]?)
    end
    code = params["code"]? || invalid_callback("no code")
    exchange(code, request.verifier, request.nonce, now)
  end

  # Exchanges the authorization *code* for tokens and verifies the ID token. `#callback` calls it;
  # call it directly only if you check the authorization response yourself.
  #
  # Raises `VerificationError` if the provider refuses the code (`invalid_grant`, e.g. for a
  # wrong *verifier*) or the ID token fails verification, `ProviderError` if the provider can't be
  # reached or answers badly.
  def exchange(code : String, verifier : String, nonce : String, now : Time = Time.utc) : Login
    form = URI::Params{
      "grant_type"    => "authorization_code",
      "code"          => code,
      "redirect_uri"  => @redirect_uri,
      "code_verifier" => verifier,
    }
    tokens = token_response("code", form).to_tokens(now)
    Login.new(verify(tokens.id_token, nonce, now), tokens)
  end

  # New tokens for *login*, with its refresh token (RFC 6749, section 6): the login with the new
  # tokens. Keep it in place of the old one: a new refresh token replaces the old, which the
  # provider may have revoked. Without a new one, the old refresh token is kept.
  #
  # A new ID token is verified as at the login, without a nonce, and must be about the same user
  # for the same client: `sub`, `aud` and `azp` as in the old one (OpenID Connect Core 1.0,
  # section 12.2). Without a new ID token, the old one and its claims are kept.
  #
  # Raises `ArgumentError` if *login* has no refresh token, `VerificationError` if the provider
  # refuses the refresh token (`invalid_grant`, e.g. an expired or revoked one: log in again) or
  # the new ID token fails verification, `ProviderError` if the provider can't be reached or
  # answers badly.
  def refresh(login : Login, now : Time = Time.utc) : Login
    refresh_token = login.tokens.refresh_token || raise ArgumentError.new("the login has no refresh token")
    form = URI::Params{
      "grant_type"    => "refresh_token",
      "refresh_token" => refresh_token,
    }
    response = token_response("refresh token", form)
    claims = login.claims
    if id_token = response.id_token
      claims = verify_signed(id_token, now)
      @verifier.check_refreshed(claims, login.claims)
    end
    Login.new(claims, response.to_tokens(now, login.tokens))
  end

  # Verifies the signature and the claims of *id_token* (OpenID Connect Core 1.0, 3.1.3.7) and
  # returns its claims. *nonce* is the one sent in the authorization request.
  #
  # The algorithm must be one of RS256, RS384, RS512, ES256 and ES384 that the provider offers:
  # `none` and the HMAC algorithms are never accepted. `exp`, `iat` and `nbf` allow 60 seconds of
  # clock skew.
  def verify(id_token : String, nonce : String, now : Time = Time.utc) : Claims
    claims = verify_signed(id_token, now)
    @verifier.check_nonce(claims, nonce)
    claims
  end

  # The claims from the UserInfo endpoint for the user of *login*, with its access token.
  def userinfo(login : Login) : UserInfo
    userinfo(login.tokens.access_token, login.claims.subject)
  end

  # The claims from the UserInfo endpoint (OpenID Connect Core 1.0, section 5.3) for *access_token*,
  # e.g. a refreshed one. *subject* is the `sub` of the user's ID token: the response must be about
  # the same user (section 5.3.2).
  #
  # Raises `VerificationError` if the response is about another user, `ProviderError` if the
  # provider has no UserInfo endpoint, refuses the token, e.g. an expired one, or answers badly.
  # Signed or encrypted responses (`application/jwt`) are not supported.
  def userinfo(access_token : String, subject : String) : UserInfo
    url = discover.userinfo_endpoint || raise ProviderError.new("the provider has no UserInfo endpoint")
    headers = HTTP::Headers{"Accept" => "application/json", "Authorization" => "Bearer #{access_token}"}
    response = with_client(url) { |client, uri| client.get(uri.request_target, headers: headers) }
    unless response.success?
      # RFC 6750, section 3: the error is in the WWW-Authenticate header
      error = response.headers["WWW-Authenticate"]?.try { |challenge| " (#{challenge})" }
      raise ProviderError.new("the UserInfo endpoint answered #{response.status_code}#{error}")
    end
    if response.mime_type.try(&.media_type) == "application/jwt"
      raise ProviderError.new("signed or encrypted UserInfo responses are not supported")
    end
    claims = parse("the UserInfo response") { JSON.parse(response.body) }
    raise ProviderError.new("the UserInfo response is not an object") unless claims.as_h?
    unless claims["sub"]?.try(&.as_s?) == subject
      raise VerificationError.new("UserInfo: the subject is not the ID token's")
    end
    UserInfo.new(claims)
  end

  private def fetch_metadata : Metadata
    url = "#{@issuer.chomp('/')}/.well-known/openid-configuration"
    metadata = begin
      get(url, Metadata)
    rescue ex : ProviderError
      raise DiscoveryError.new(ex.message, cause: ex)
    end
    unless metadata.issuer == @issuer
      raise DiscoveryError.new("discovery names the issuer #{metadata.issuer}, expected #{@issuer}")
    end
    metadata.endpoints.each do |endpoint|
      raise DiscoveryError.new("discovery names an endpoint without https: #{endpoint}") unless secure?(endpoint)
    end
    if (methods = metadata.code_challenge_methods_supported) && !methods.includes?("S256")
      raise DiscoveryError.new("the provider doesn't support PKCE with S256")
    end
    metadata
  end

  # RFC 9207: if the authorization response names an issuer, it must be this provider. It must
  # name one if the provider says it does.
  private def check_response_issuer(iss : String?) : Nil
    if iss
      invalid_callback("wrong issuer") unless iss == @issuer
    elsif discover.authorization_response_iss_parameter_supported?
      invalid_callback("no issuer")
    end
  end

  # Raises `ArgumentError` if *extra* names one of the *reserved* parameters of *request*. Checked
  # first, so the mistake shows whether or not the provider can be reached or has the endpoint.
  private def check_extra(extra : Enumerable({String, String})?, reserved : Array(String), request : String) : Nil
    extra.try &.each do |name, _|
      raise ArgumentError.new("#{name} is set by #{request}") if reserved.includes?(name)
    end
  end

  # *url* with the parameters from *extra* (see `#check_extra`), then the ones the block sets. The
  # endpoint's own query is kept (RFC 6749, section 3.1), and each parameter appears once.
  private def endpoint_uri(url : String, extra : Enumerable({String, String})?, & : URI::Params ->) : URI
    uri = URI.parse(url)
    params = uri.query_params
    extra.try &.each { |name, value| params[name] = value }
    yield params
    uri.query_params = params
    uri
  end

  # Requests tokens with *form*, for a *grant* such as the code: the successful token response.
  # Raises `VerificationError` if the provider refuses the grant (`invalid_grant`).
  private def token_response(grant : String, form : URI::Params) : TokenResponse
    response = token_request(form)
    unless response.success?
      error = ErrorResponse.parse?(response.body)
      if response.status.bad_request? && error.try(&.error) == "invalid_grant"
        raise VerificationError.new("the provider refused the #{grant}: #{error}")
      end
      raise ProviderError.new("the token endpoint answered #{response.status_code} #{error}".rstrip)
    end
    tokens = parse("the token response") { TokenResponse.from_json(response.body) }
    unless tokens.token_type.compare("Bearer", case_insensitive: true) == 0
      raise ProviderError.new("the token response has the token type #{tokens.token_type}, expected Bearer")
    end
    tokens
  end

  # The claims of *id_token*, verified with the provider's keys, without a nonce check.
  private def verify_signed(id_token : String, now : Time) : Claims
    metadata = discover
    @verifier.verify(id_token, metadata.id_token_signing_alg_values_supported, now) do
      get(metadata.jwks_uri, JWT::JWKS::JWKSet).keys
    end
  end

  # POSTs *form* to the token endpoint, authenticated as the client: with `client_secret_basic`,
  # `client_secret_post` if that is all the provider offers, or as a public client with `none`.
  private def token_request(form : URI::Params) : HTTP::Client::Response
    metadata = discover
    headers = HTTP::Headers{"Accept" => "application/json"}
    secret = @client_secret
    if secret.nil? || client_secret_post?(metadata)
      form["client_id"] = @client_id
      secret.try { |value| form["client_secret"] = value }
    else
      # RFC 6749, section 2.3.1: both parts are form-urlencoded first
      credentials = "#{URI.encode_www_form(@client_id)}:#{URI.encode_www_form(secret)}"
      headers["Authorization"] = "Basic #{Base64.strict_encode(credentials)}"
    end
    with_client(metadata.token_endpoint) do |client, uri|
      client.post(uri.request_target, headers: headers, form: form.to_s)
    end
  end

  # Whether the provider offers `client_secret_post` but not `client_secret_basic`.
  private def client_secret_post?(metadata : Metadata) : Bool
    methods = metadata.token_endpoint_auth_methods_supported
    methods.includes?("client_secret_post") && !methods.includes?("client_secret_basic")
  end

  private def invalid_callback(message : String) : NoReturn
    raise VerificationError.new("callback: #{message}")
  end

  # Whether *url* uses https, or http on a loopback host.
  private def secure?(url : String) : Bool
    uri = URI.parse(url)
    return false unless uri.host.presence
    uri.scheme == "https" || (uri.scheme == "http" && LOOPBACK.includes?(uri.hostname))
  rescue URI::Error
    false
  end

  private def get(url : String, type : T.class) : T forall T
    response = with_client(url) do |client, uri|
      client.get(uri.request_target, headers: HTTP::Headers{"Accept" => "application/json"})
    end
    raise ProviderError.new("#{url} answered #{response.status_code}") unless response.success?
    parse(url) { T.from_json(response.body) }
  end

  # Yields a client for *url*, with timeouts, and the parsed *url*, and closes the client.
  private def with_client(url : String, &)
    uri = URI.parse(url)
    client = HTTP::Client.new(uri)
    client.connect_timeout = CONNECT_TIMEOUT
    client.read_timeout = READ_TIMEOUT
    begin
      yield client, uri
    ensure
      client.close
    end
  rescue ex : IO::Error | OpenSSL::Error | URI::Error | ArgumentError
    raise ProviderError.new("#{url} can't be reached: #{ex.message}", cause: ex)
  end

  private def parse(what : String, &)
    yield
  rescue ex : JSON::ParseException
    raise ProviderError.new("#{what} is malformed: #{ex.message}", cause: ex)
  end
end
