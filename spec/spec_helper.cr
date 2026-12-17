require "spec"
require "http/server"
require "openssl/hmac"
require "../src/radbas-oidc"

alias OIDC = Radbas::OIDC

# The libcrypto functions for signing test tokens, besides those of the standard library and the
# library.
lib LibCrypto
  fun d2i_autoprivatekey = d2i_AutoPrivateKey(a : Void**, pp : UInt8**, length : LibC::Long) : Void*
  fun i2d_pubkey = i2d_PUBKEY(pkey : Void*, pp : UInt8**) : LibC::Int
  fun evp_digest_sign_init = EVP_DigestSignInit(ctx : EVP_MD_CTX, pctx : Void**, md : EVP_MD, engine : Void*, pkey : Void*) : LibC::Int
  fun evp_digest_sign_final = EVP_DigestSignFinal(ctx : EVP_MD_CTX, sig : UInt8*, siglen : LibC::SizeT*) : LibC::Int
end

# A test key: the private key as PEM, and the public key as JWK.
record TestKey, kid : String, alg : String, pem : String, jwk : JSON::Any do
  def self.load(name : String, alg : String) : TestKey
    dir = "#{__DIR__}/fixtures"
    new(name, alg, File.read("#{dir}/#{name}.pem"), JSON.parse(File.read("#{dir}/#{name}.json")))
  end

  # The public key as PEM, as a signer of HS256 with alg confusion would use it.
  def public_pem : String
    with_pkey do |pkey|
      der = Bytes.new(LibCrypto.i2d_pubkey(pkey, nil))
      pointer = der.to_unsafe
      LibCrypto.i2d_pubkey(pkey, pointerof(pointer))
      "-----BEGIN PUBLIC KEY-----\n#{Base64.encode(der)}-----END PUBLIC KEY-----\n"
    end
  end

  # The signature of *data* with this key, DER-encoded for EC keys.
  def sign(digest : String, data : String) : Bytes
    with_pkey do |pkey|
      ctx = LibCrypto.evp_md_ctx_new
      begin
        size = LibC::SizeT.new(0)
        ok = LibCrypto.evp_digest_sign_init(ctx, nil, LibCrypto.evp_get_digestbyname(digest), nil, pkey) == 1 &&
             LibCrypto.evp_digestupdate(ctx, data, data.bytesize) == 1 &&
             LibCrypto.evp_digest_sign_final(ctx, nil, pointerof(size)) == 1
        raise "signing failed" unless ok
        signature = Bytes.new(size)
        raise "signing failed" unless LibCrypto.evp_digest_sign_final(ctx, signature, pointerof(size)) == 1
        signature[0, size]
      ensure
        LibCrypto.evp_md_ctx_free(ctx)
      end
    end
  end

  private def with_pkey(&)
    der = Base64.decode(pem.lines.reject(&.starts_with?("-----")).join)
    pointer = der.to_unsafe
    pkey = LibCrypto.d2i_autoprivatekey(nil, pointerof(pointer), der.size)
    raise "invalid private key #{kid}" if pkey.null?
    begin
      yield pkey
    ensure
      LibCrypto.evp_pkey_free(pkey)
    end
  end
end

# A compact JWS of *claims*, signed by *key* with *alg*: `none` signs with nothing, `HS256` with
# the public key as the secret (alg confusion). *header* adds header parameters.
def sign_jwt(claims, key : TestKey = RSA1, alg : String = key.alg, kid : String? = key.kid, **header) : String
  head = {"alg" => JSON::Any.new(alg), "typ" => JSON::Any.new("JWT")}
  kid.try { |value| head["kid"] = JSON::Any.new(value) }
  header.each { |name, value| head[name.to_s] = JSON.parse(value.to_json) }
  input = [head.to_json, claims.to_json].join('.') { |json| Base64.urlsafe_encode(json, padding: false) }
  signature =
    case alg
    when "none"  then Bytes.empty
    when "HS256" then OpenSSL::HMAC.digest(:sha256, key.public_pem, input)
    when .starts_with?("RS")
      key.sign("SHA#{alg[2..]}", input)
    else
      size = alg == "ES256" ? 32 : 48
      ecdsa_raw(key.sign("SHA#{alg[2..]}", input), size)
    end
  "#{input}.#{Base64.urlsafe_encode(signature, padding: false)}"
end

# The DER-encoded ECDSA *signature* as R and S, each *size* bytes (RFC 7518, section 3.4).
def ecdsa_raw(signature : Bytes, size : Int32) : Bytes
  # SEQUENCE { INTEGER r, INTEGER s }: short lengths for P-256 and P-384
  raise "not a DER sequence" unless signature[0] == 0x30 && signature[1] < 0x80
  raw = Bytes.new(2 * size)
  offset = 2
  2.times do |i|
    raise "not a DER integer" unless signature[offset] == 0x02
    length = signature[offset + 1].to_i
    value = signature[offset + 2, length]
    value = value[value.size - size..] if value.size > size # a leading zero
    value.copy_to(raw + ((i + 1) * size - value.size))
    offset += 2 + length
  end
  raw
end

RSA1  = TestKey.load("rsa1", "RS256")
RSA2  = TestKey.load("rsa2", "RS256")
EC256 = TestKey.load("ec256", "ES256")
EC384 = TestKey.load("ec384", "ES384")

CLIENT_ID = "client"
# with characters that RFC 6749, section 2.3.1, form-urlencodes for HTTP Basic
CLIENT_SECRET = "s3cr:t+%"
REDIRECT_URI  = "http://app.test/callback"

# An OpenID Connect provider on `127.0.0.1` with discovery, a key set and a token endpoint.
#
# `#authorize` stands in for the login page: it takes the query of an authorization URI and
# returns the query of the callback. The token endpoint checks the client, the code and the PKCE
# verifier, and answers with an ID token signed by `#signing_key`, whose claims `#claims` may change.
class FakeProvider
  # A code handed out by `#authorize`, with what the authorization request carried.
  record Grant, challenge : String, nonce : String, redirect_uri : String

  getter issuer : String
  property keys : Array(TestKey) = [RSA1, EC256, EC384]
  property signing_key : TestKey = RSA1
  # Published after `#keys`, e.g. keys the client must ignore.
  property extra_jwks = [] of JSON::Any
  # The issuer named in discovery, `#issuer` by default.
  property discovery_issuer : String?
  property algorithms = %w[RS256 ES256 ES384]
  property auth_methods = %w[client_secret_basic client_secret_post]
  # Changes the claims of the next ID tokens, after the defaults are set.
  property claims : Proc(Hash(String, JSON::Any), Nil) = ->(_claims : Hash(String, JSON::Any)) { }
  # Changes the header of the next ID tokens.
  property sign : Proc(Hash(String, JSON::Any), String)?
  property token_status : HTTP::Status? = nil
  property token_type = "Bearer"
  property expires_in = JSON::Any.new(300)
  # Advertised in discovery; `#authorize` adds `iss` to the callback then (RFC 9207).
  property? iss_parameter = false
  property challenge_methods : Array(String)? = %w[S256]
  # The base of the advertised endpoints, `#issuer` by default.
  property endpoint_base : String?
  # Whether discovery names the UserInfo endpoint.
  property? userinfo = true
  # The advertised UserInfo endpoint, `<base>/userinfo` by default.
  property userinfo_url : String?
  # The UserInfo response for a valid access token, as JSON.
  property userinfo_body = %({"sub": "user-1", "email": "john@example.com", "email_verified": true, "name": "John"})
  property userinfo_content_type = "application/json"
  # The `Authorization` header of the last UserInfo request.
  getter userinfo_authorization : String?
  getter discoveries = 0
  getter key_fetches = 0
  # How the client authenticated at the token endpoint: `basic`, `post` or `none`.
  getter client_auth : String?
  # Whether a refresh answers with a new ID token, and with a new refresh token (rotation).
  property? refresh_id_token = true
  property? rotate_refresh_token = false
  # Added to every successful token response, replacing its own: e.g. parameters the client must ignore.
  property token_fields = {} of String => JSON::Any
  # The end session endpoint named in discovery, none by default.
  property end_session_url : String?
  # The form of the last token request.
  getter token_form : URI::Params?

  @grants = {} of String => Grant
  @refresh_tokens = Set(String).new
  @rotations = 0

  def initialize
    @server = HTTP::Server.new { |context| handle(context) }
    address = @server.bind_tcp("127.0.0.1", 0)
    @issuer = "http://127.0.0.1:#{address.port}"
    spawn { @server.listen unless @server.closed? }
  end

  def close : Nil
    @server.close
  end

  def provider(
    issuer : String = @issuer,
    scopes : String = OIDC::Provider::DEFAULT_SCOPES,
    secret : String? = CLIENT_SECRET,
  ) : OIDC::Provider
    OIDC::Provider.new(issuer, CLIENT_ID, secret, REDIRECT_URI, scopes)
  end

  # The login page: checks the authorization request and returns the query of the callback.
  def authorize(uri : URI) : URI::Params
    params = uri.query_params
    raise "wrong client" unless params["client_id"] == CLIENT_ID && params["response_type"] == "code"
    raise "no S256" unless params["code_challenge_method"] == "S256"
    code = OIDC.random_token
    @grants[code] = Grant.new(params["code_challenge"], params["nonce"], params["redirect_uri"])
    callback = URI::Params{"code" => code, "state" => params["state"]}
    callback["iss"] = @issuer if @iss_parameter
    callback
  end

  # A signed ID token with *nonce*, if any, and the default claims, changed by `#claims`.
  def id_token(nonce : String?, now : Time = Time.utc) : String
    claims = {
      "iss"            => JSON::Any.new(@issuer),
      "sub"            => JSON::Any.new("user-1"),
      "aud"            => JSON::Any.new(CLIENT_ID),
      "exp"            => JSON::Any.new((now + 5.minutes).to_unix),
      "iat"            => JSON::Any.new(now.to_unix),
      "email"          => JSON::Any.new("john@example.com"),
      "email_verified" => JSON::Any.new(true),
      "name"           => JSON::Any.new("John"),
    }
    nonce.try { |value| claims["nonce"] = JSON::Any.new(value) }
    @claims.call(claims)
    if sign = @sign
      sign.call(claims)
    else
      sign_jwt(claims, @signing_key)
    end
  end

  private def handle(context : HTTP::Server::Context) : Nil
    response = context.response
    case context.request.path
    when "/.well-known/openid-configuration"
      @discoveries += 1
      response.content_type = "application/json"
      base = @endpoint_base || @issuer
      {
        issuer:                                         @discovery_issuer || @issuer,
        authorization_endpoint:                         "#{base}/authorize?prompt=login",
        token_endpoint:                                 "#{base}/token",
        jwks_uri:                                       "#{base}/jwks",
        userinfo_endpoint:                              (@userinfo_url || "#{base}/userinfo" if @userinfo),
        end_session_endpoint:                           @end_session_url,
        id_token_signing_alg_values_supported:          @algorithms,
        token_endpoint_auth_methods_supported:          @auth_methods,
        code_challenge_methods_supported:               @challenge_methods,
        authorization_response_iss_parameter_supported: @iss_parameter,
      }.to_json(response)
    when "/jwks"
      @key_fetches += 1
      response.content_type = "application/json"
      {keys: @keys.map(&.jwk) + @extra_jwks}.to_json(response)
    when "/token"
      token(context)
    when "/userinfo"
      userinfo(context)
    else
      response.status = :not_found
    end
  end

  private def token(context : HTTP::Server::Context) : Nil
    response = context.response
    response.content_type = "application/json"
    if status = @token_status
      response.status = status
      return
    end
    @token_form = form = URI::Params.parse(context.request.body.try(&.gets_to_end) || "")
    unless client_authenticated?(context.request, form)
      response.status = :unauthorized
      {error: "invalid_client"}.to_json(response)
      return
    end
    refresh = form["grant_type"]? == "refresh_token"
    unless body = refresh ? refresh_grant(form) : code_grant(form)
      response.status = :bad_request
      {error: "invalid_grant", error_description: "the #{refresh ? "refresh token" : "code"} is invalid"}.to_json(response)
      return
    end
    body.merge(@token_fields).to_json(response)
  end

  # The token response for a valid code and PKCE verifier, with the refresh token `rt`.
  private def code_grant(form : URI::Params) : Hash(String, JSON::Any)?
    grant = @grants.delete(form["code"]? || "")
    return unless grant
    return unless form["grant_type"]? == "authorization_code" && form["redirect_uri"]? == grant.redirect_uri
    return unless OIDC::PKCE.challenge(form["code_verifier"]? || "") == grant.challenge
    @refresh_tokens << "rt"
    token_body("at", id_token(grant.nonce), "rt")
  end

  # The token response for a valid refresh token: the access token `at2`, an ID token without a
  # nonce if `#refresh_id_token?`, and a new refresh token (`rt2`, `rt3`, …) if
  # `#rotate_refresh_token?`, which revokes the old one.
  private def refresh_grant(form : URI::Params) : Hash(String, JSON::Any)?
    refresh_token = form["refresh_token"]? || ""
    return unless @refresh_tokens.includes?(refresh_token)
    if @rotate_refresh_token
      @refresh_tokens.delete(refresh_token)
      @rotations += 1
      new_refresh_token = "rt#{@rotations + 1}"
      @refresh_tokens << new_refresh_token
    end
    token_body("at2", (id_token(nil) if @refresh_id_token), new_refresh_token)
  end

  private def token_body(access_token : String, id_token : String?, refresh_token : String?) : Hash(String, JSON::Any)
    body = {
      "access_token" => JSON::Any.new(access_token),
      "token_type"   => JSON::Any.new(@token_type),
      "expires_in"   => @expires_in,
    }
    id_token.try { |value| body["id_token"] = JSON::Any.new(value) }
    refresh_token.try { |value| body["refresh_token"] = JSON::Any.new(value) }
    body
  end

  # Answers for the access token `at` (RFC 6750, section 2.1).
  private def userinfo(context : HTTP::Server::Context) : Nil
    response = context.response
    @userinfo_authorization = authorization = context.request.headers["Authorization"]?
    unless authorization == "Bearer at"
      response.status = :unauthorized
      response.headers["WWW-Authenticate"] = %(Bearer error="invalid_token")
      return
    end
    response.content_type = @userinfo_content_type
    response.print(@userinfo_body)
  end

  private def client_authenticated?(request : HTTP::Request, form : URI::Params) : Bool
    if header = request.headers["Authorization"]?
      @client_auth = "basic"
      id, _, secret = Base64.decode_string(header.lchop("Basic ")).partition(':')
      URI.decode_www_form(id) == CLIENT_ID && URI.decode_www_form(secret) == CLIENT_SECRET
    elsif secret = form["client_secret"]?
      @client_auth = "post"
      form["client_id"]? == CLIENT_ID && secret == CLIENT_SECRET
    else
      @client_auth = "none"
      form["client_id"]? == CLIENT_ID
    end
  end
end

def with_fake(&)
  fake = FakeProvider.new
  yield fake
ensure
  fake.try &.close
end

# Logs in at *provider* through *fake*.
def login(fake : FakeProvider, provider : OIDC::Provider, now : Time = Time.utc) : OIDC::Login
  request = OIDC::AuthorizationRequest.new
  provider.callback(fake.authorize(provider.authorize_uri(request)), request, now)
end
