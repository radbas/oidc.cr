# An OpenID Connect provider, seen from one client: the authorization code flow with PKCE.
#
# ```
# provider = Radbas::OIDC::Provider.new("https://login.example.com", "client", "secret",
#   "https://app.example.com/auth/oidc/callback")
#
# # start the login: keep state, nonce and verifier until the callback
# state, nonce, verifier = Radbas::OIDC.random_token, Radbas::OIDC.random_token, Radbas::OIDC::PKCE.verifier
# redirect_to provider.authorize_uri(state, nonce, verifier)
#
# # the callback: compare `state`, then exchange the code
# claims = provider.exchange(code, verifier, nonce)
# claims.subject # => "248289761001"
# ```
#
# Discovery is lazy, on first use, and then cached, so an application starts while the provider
# is down. The key set is cached too, and fetched again when a token names an unknown key (key
# rotation), at most once per `KEYS_REFRESH`. A `Provider` can be shared between fibers.
class Radbas::OIDC::Provider
  DEFAULT_SCOPES = "openid email profile"

  # The signature algorithms accepted for ID tokens, if the provider supports them too. `none` and
  # the HMAC algorithms are never accepted: an HMAC key would be the client secret or, with alg
  # confusion, a public key.
  ALGORITHMS = %w[RS256 RS384 RS512 ES256 ES384]

  # Clock skew allowed for `exp`, `iat` and `nbf`.
  LEEWAY = 60.seconds

  # The key set is fetched again for an unknown key at most this often.
  KEYS_REFRESH = 1.minute

  CONNECT_TIMEOUT = 5.seconds
  READ_TIMEOUT    = 10.seconds

  private CURVES = {"ES256" => "P-256", "ES384" => "P-384"}

  # The token endpoint's answer, as far as it matters here.
  private struct TokenResponse
    include JSON::Serializable

    getter id_token : String
  end

  getter issuer : String
  getter client_id : String
  getter redirect_uri : String
  # Space-separated, as sent in the authorization request.
  getter scopes : String

  @metadata : Metadata?
  @keys : Array(JWT::JWKS::JWK)?
  @keys_fetched_at : Time?
  @metadata_mutex = Mutex.new
  @keys_mutex = Mutex.new

  # *issuer* must be exactly the `iss` of the provider's tokens. *scopes* must include `openid`.
  def initialize(@issuer : String, @client_id : String, @client_secret : String, @redirect_uri : String,
                 @scopes : String = DEFAULT_SCOPES)
    raise ArgumentError.new("scopes must include openid") unless @scopes.split.includes?("openid")
  end

  # The provider's discovery document, fetched on first use. Its `issuer` must equal `#issuer`
  # exactly. Raises `DiscoveryError`; a failed discovery is tried again on the next call.
  def discover : Metadata
    @metadata_mutex.synchronize { @metadata ||= fetch_metadata }
  end

  # Where to send the user to log in: the authorization endpoint with *state*, *nonce* and the
  # `S256` challenge of the PKCE *verifier*.
  def authorize_uri(state : String, nonce : String, verifier : String) : String
    oauth_client(discover).get_authorize_uri(@scopes, state) do |form|
      form.add("nonce", nonce)
      form.add("code_challenge", PKCE.challenge(verifier))
      form.add("code_challenge_method", "S256")
    end
  end

  # Exchanges the authorization *code* for tokens and returns the verified claims of the ID token.
  #
  # Raises `VerificationError` if the provider refuses the code (`invalid_grant`, e.g. for a
  # wrong *verifier*) or the ID token fails verification, `ProviderError` if the provider can't be
  # reached or answers badly.
  def exchange(code : String, verifier : String, nonce : String, now : Time = Time.utc) : Claims
    metadata = discover
    response = with_client(metadata.token_endpoint) do |http_client|
      oauth = oauth_client(metadata)
      oauth.http_client = http_client
      oauth.make_token_request do |form, _|
        form.add("grant_type", "authorization_code")
        form.add("code", code)
        form.add("redirect_uri", @redirect_uri)
        form.add("code_verifier", verifier)
      end
    end
    unless response.success?
      error = oauth_error(response.body)
      if response.status.bad_request? && error == "invalid_grant"
        raise VerificationError.new("the provider refused the code: #{error}")
      end
      raise ProviderError.new("the token endpoint answered #{response.status_code} #{error}".rstrip)
    end
    id_token = parse("the token response") { TokenResponse.from_json(response.body).id_token }
    verify(id_token, nonce, now)
  end

  # Verifies the signature and the claims of *id_token* (OpenID Connect Core 1.0, 3.1.3.7) and
  # returns its claims. *nonce* is the one sent in the authorization request.
  def verify(id_token : String, nonce : String, now : Time = Time.utc) : Claims
    metadata = discover
    header = header(id_token)
    alg = header["alg"]?.try(&.as_s?)
    unless alg && ALGORITHMS.includes?(alg) && metadata.id_token_signing_alg_values_supported.includes?(alg)
      invalid("algorithm #{alg.inspect} is not accepted")
    end
    jwk = key(metadata, header["kid"]?.try(&.as_s?), alg, now)
    payload = decode(id_token, jwk, alg)
    check(payload, nonce, now)
    Claims.new(payload)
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
    metadata
  end

  # The key for *kid* and *alg*. Fetches the key set on first use, and again for an unknown key
  # if the last fetch is at least `KEYS_REFRESH` ago.
  private def key(metadata : Metadata, kid : String?, alg : String, now : Time) : JWT::JWKS::JWK
    @keys_mutex.synchronize do
      keys, fetched_at = @keys, @keys_fetched_at
      if keys.nil? || fetched_at.nil? || (find_key(keys, kid, alg).nil? && now - fetched_at >= KEYS_REFRESH)
        keys = get(metadata.jwks_uri, JWT::JWKS::JWKSet).keys
        @keys, @keys_fetched_at = keys, now
      end
      find_key(keys, kid, alg) || invalid("no key #{kid.inspect} for #{alg} in the key set")
    end
  end

  # The signing key with *kid* whose type fits *alg*. Without *kid*, the only key that fits.
  private def find_key(keys : Array(JWT::JWKS::JWK), kid : String?, alg : String) : JWT::JWKS::JWK?
    candidates = keys.select { |jwk| fits?(jwk, alg) }
    return candidates.find(&.kid.==(kid)) if kid
    candidates.first if candidates.size == 1
  end

  private def fits?(jwk : JWT::JWKS::JWK, alg : String) : Bool
    return false if jwk.alg.try(&.!=(alg)) || jwk.use.try(&.!=("sig"))
    if alg.starts_with?("RS")
      jwk.kty == "RSA"
    else
      jwk.kty == "EC" && jwk.crv == CURVES[alg]?
    end
  end

  private def header(id_token : String) : Hash(String, JSON::Any)
    parts = id_token.split('.')
    invalid("not a signed JWT") unless parts.size == 3
    JSON.parse(Base64.decode_string(parts[0])).as_h
  rescue ex : Base64::Error | JSON::ParseException | TypeCastError
    raise VerificationError.new("ID token: malformed header", cause: ex)
  end

  # The payload of *id_token*, if its signature is valid. The claims are checked by `#check`.
  private def decode(id_token : String, jwk : JWT::JWKS::JWK, alg : String) : JSON::Any
    JWT.decode(id_token, jwk.to_pem, JWT::Algorithm.parse(alg), verify: true, validate: false)[0]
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

  # Who issued the token, about whom, and for whom.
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

  private def oauth_client(metadata : Metadata) : OAuth2::Client
    methods = metadata.token_endpoint_auth_methods_supported
    scheme = if !methods.includes?("client_secret_basic") && methods.includes?("client_secret_post")
               OAuth2::AuthScheme::RequestBody
             else
               OAuth2::AuthScheme::HTTPBasic
             end
    OAuth2::Client.new(URI.parse(metadata.token_endpoint).host || "", @client_id, @client_secret,
      authorize_uri: metadata.authorization_endpoint, token_uri: metadata.token_endpoint,
      redirect_uri: @redirect_uri, auth_scheme: scheme)
  end

  # The `error` of an OAuth 2.0 error response, if *body* is one.
  private def oauth_error(body : String) : String?
    OAuth2::ErrorResponse.from_json(body).error
  rescue JSON::ParseException
    nil
  end

  private def get(url : String, type : T.class) : T forall T
    response = with_client(url) do |client|
      client.get(URI.parse(url).request_target, headers: HTTP::Headers{"Accept" => "application/json"})
    end
    raise ProviderError.new("#{url} answered #{response.status_code}") unless response.success?
    parse(url) { T.from_json(response.body) }
  end

  # Yields a client for the host of *url*, with timeouts, and closes it.
  private def with_client(url : String, &)
    client = HTTP::Client.new(URI.parse(url))
    client.connect_timeout = CONNECT_TIMEOUT
    client.read_timeout = READ_TIMEOUT
    begin
      yield client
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
