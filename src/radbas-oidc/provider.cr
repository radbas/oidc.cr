# An OpenID Connect provider, seen from one client: the authorization code flow with PKCE.
#
# ```
# provider = Radbas::OIDC::Provider.new("https://login.example.com", "client", "secret",
#   "https://app.example.com/auth/oidc/callback")
#
# # start the login: keep the request until the callback
# request = Radbas::OIDC::AuthorizationRequest.new
# redirect_to provider.authorize_uri(request)
#
# # the callback: check the response and exchange the code
# login = provider.callback(query_params, request)
# login.claims.subject           # => "248289761001"
# provider.userinfo(login).email # => "ada@example.com"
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

  # The signature algorithms accepted for ID tokens, if the provider supports them too. `none` and
  # the HMAC algorithms are never accepted: an HMAC key would be the client secret or, with alg
  # confusion, a public key.
  ALGORITHMS = %w[RS256 RS384 RS512 ES256 ES384]

  # Clock skew allowed for `exp`, `iat` and `nbf`.
  LEEWAY = 60.seconds

  # The authorization request parameters that `#authorize_uri` sets itself.
  RESERVED_PARAMETERS = %w[response_type client_id redirect_uri scope state nonce code_challenge code_challenge_method]

  # The logout request parameters that `#logout_uri` sets itself.
  LOGOUT_PARAMETERS = %w[client_id id_token_hint post_logout_redirect_uri state]

  CONNECT_TIMEOUT = 5.seconds
  READ_TIMEOUT    = 10.seconds

  # Hosts that may be reached over plain http, for development.
  private LOOPBACK = {"localhost", "127.0.0.1", "::1"}

  # An OAuth 2.0 error response (RFC 6749, section 5.2).
  private struct ErrorResponse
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

  # A successful token response (RFC 6749, section 5.1), from which `Tokens` are made. Other
  # parameters are ignored. A refresh may leave out the ID token (OpenID Connect Core 1.0,
  # section 12.2) and the refresh token (RFC 6749, section 6).
  private struct TokenResponse
    include JSON::Serializable

    getter access_token : String
    getter token_type : String
    getter id_token : String?
    @[JSON::Field(converter: Radbas::OIDC::Tokens::Seconds)]
    getter expires_in : Int64?
    getter refresh_token : String?
    getter scope : String?
  end

  getter issuer : String
  getter client_id : String
  getter redirect_uri : String
  # Space-separated, as sent in the authorization request.
  getter scopes : String

  @metadata : Metadata?
  @metadata_mutex = Mutex.new
  @keys = KeySet.new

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
    response = token_response("code", URI::Params{
      "grant_type"    => "authorization_code",
      "code"          => code,
      "redirect_uri"  => @redirect_uri,
      "code_verifier" => verifier,
    })
    id_token = response.id_token || raise ProviderError.new("the token response has no ID token")
    claims = verify(id_token, nonce, now)
    Login.new(claims, tokens(response, id_token, response.refresh_token, response.scope, now))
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
    response = token_response("refresh token", URI::Params{
      "grant_type"    => "refresh_token",
      "refresh_token" => refresh_token,
    })
    claims = login.claims
    if id_token = response.id_token
      claims = verify_refreshed(id_token, claims, now)
    end
    tokens = tokens(response, id_token || login.tokens.id_token, response.refresh_token || refresh_token,
      response.scope || login.tokens.scope, now)
    Login.new(claims, tokens)
  end

  # Verifies the signature and the claims of *id_token* (OpenID Connect Core 1.0, 3.1.3.7) and
  # returns its claims. *nonce* is the one sent in the authorization request.
  def verify(id_token : String, nonce : String, now : Time = Time.utc) : Claims
    metadata = discover
    payload = decode(id_token, metadata, now)
    check(payload, nonce, now)
    Claims.new(payload)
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
    endpoints = {metadata.authorization_endpoint, metadata.token_endpoint, metadata.jwks_uri,
                 metadata.userinfo_endpoint, metadata.end_session_endpoint}
    endpoints.each do |endpoint|
      next unless endpoint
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

  private def tokens(response : TokenResponse, id_token : String, refresh_token : String?, scope : String?,
                     now : Time) : Tokens
    Tokens.new(response.access_token, response.token_type, id_token, response.expires_in,
      expires_at(response.expires_in, now), refresh_token, scope)
  end

  # When the access token expires: *expires_in* seconds after *now*. Nil without a usable lifetime.
  private def expires_at(expires_in : Int64?, now : Time) : Time?
    return unless expires_in && expires_in >= 0
    now + expires_in.seconds
  rescue OverflowError | ArgumentError
    nil # beyond what a Time holds
  end

  # The claims of a refreshed *id_token*, which must be about the same user for the same client as
  # the *original* claims (OpenID Connect Core 1.0, section 12.2). No nonce is required.
  private def verify_refreshed(id_token : String, original : Claims, now : Time) : Claims
    payload = decode(id_token, discover, now)
    claims = payload.as_h? || invalid("the claims are not an object")
    check_parties(claims)
    check_times(claims, now)
    before = original.raw
    invalid("not the subject of the login") unless claims["sub"]? == before["sub"]?
    invalid("not the audience of the login") unless audiences(claims["aud"]?).to_set == audiences(before["aud"]?).to_set
    invalid("not the authorized party of the login") unless claims["azp"]? == before["azp"]?
    Claims.new(payload)
  end

  # POSTs *form* to the token endpoint, authenticated as the client: with `client_secret_basic`,
  # `client_secret_post` if that is all the provider offers, or as a public client with `none`.
  private def token_request(form : URI::Params) : HTTP::Client::Response
    metadata = discover
    headers = HTTP::Headers{"Accept" => "application/json"}
    if (secret = @client_secret) && !basic_auth_unsupported?(metadata)
      # RFC 6749, section 2.3.1: both parts are form-urlencoded first
      credentials = "#{URI.encode_www_form(@client_id)}:#{URI.encode_www_form(secret)}"
      headers["Authorization"] = "Basic #{Base64.strict_encode(credentials)}"
    else
      form["client_id"] = @client_id
      secret.try { |value| form["client_secret"] = value }
    end
    with_client(metadata.token_endpoint) do |client, uri|
      client.post(uri.request_target, headers: headers, form: form.to_s)
    end
  end

  private def basic_auth_unsupported?(metadata : Metadata) : Bool
    methods = metadata.token_endpoint_auth_methods_supported
    !methods.includes?("client_secret_basic") && methods.includes?("client_secret_post")
  end

  # The payload of *id_token*, if it is signed by a key of the provider with an accepted
  # algorithm. The claims are checked by `#check`.
  private def decode(id_token : String, metadata : Metadata, now : Time) : JSON::Any
    payload, _ = JWT.decode(id_token, verify: true, validate: false) do |header|
      alg = header["alg"]?.try(&.as_s?)
      unless alg && ALGORITHMS.includes?(alg) && metadata.id_token_signing_alg_values_supported.includes?(alg)
        invalid("algorithm #{alg.inspect} is not accepted")
      end
      # RFC 7515, section 4.1.11: no extension is understood here
      invalid("critical header parameters are not supported") if header.has_key?("crit")
      key = @keys.key(header["kid"]?.try(&.as_s?), alg, now) do
        get(metadata.jwks_uri, JWT::JWKS::JWKSet).keys
      end
      key.to_pem
    end
    payload
  rescue ex : JWT::Error | OpenSSL::Error | Base64::Error | JSON::ParseException | TypeCastError
    raise VerificationError.new("ID token: #{ex.message}", cause: ex)
  end

  private def check(payload : JSON::Any, nonce : String, now : Time) : Nil
    claims = payload.as_h? || invalid("the claims are not an object")
    check_parties(claims)
    check_times(claims, now)
    token_nonce = claims["nonce"]?.try(&.as_s?) || invalid("no nonce")
    invalid("wrong nonce") unless Crypto::Subtle.constant_time_compare(token_nonce, nonce)
  end

  # Who issued the token, about whom, and for whom. Other audiences are trusted only if the client
  # is the authorized party (`azp`), and an `azp` must be the client. This is stricter than OpenID
  # Connect Core 1.0 with errata set 2, which leaves `azp` to extensions.
  private def check_parties(claims : Hash(String, JSON::Any)) : Nil
    invalid("wrong issuer") unless claims["iss"]?.try(&.as_s?) == @issuer
    invalid("no subject") unless claims["sub"]?.try(&.as_s?).presence
    audiences = audiences(claims["aud"]?)
    invalid("wrong audience") unless audiences.includes?(@client_id)
    azp = claims["azp"]?
    if (audiences.size > 1 || azp) && azp.try(&.as_s?) != @client_id
      invalid("wrong authorized party")
    end
  end

  private def check_times(claims : Hash(String, JSON::Any), now : Time) : Nil
    seconds = now.to_unix
    leeway = LEEWAY.total_seconds.to_i64
    exp = unix(claims, "exp") || invalid("no expiry")
    invalid("expired") unless seconds < exp + leeway
    iat = unix(claims, "iat") || invalid("no issue time")
    invalid("issued in the future") if iat > seconds + leeway
    unix(claims, "nbf").try { |nbf| invalid("not valid yet") if nbf > seconds + leeway }
  end

  # `aud` is a string or an array of strings.
  private def audiences(aud : JSON::Any?) : Array(String)
    case value = aud.try(&.raw)
    when String then [value]
    when Array  then value.compact_map(&.as_s?)
    else             [] of String
    end
  end

  private def unix(claims : Hash(String, JSON::Any), claim : String) : Int64?
    case value = claims[claim]?.try(&.raw)
    when Int64   then value
    when Float64 then value.abs < 1e15 ? value.to_i64 : nil # NaN fails the comparison
    end
  end

  private def invalid(message : String) : NoReturn
    raise VerificationError.new("ID token: #{message}")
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
