require "spec"
require "http/server"
require "../src/radbas-oidc"

alias OIDC = Radbas::OIDC

# A test key: the private key as PEM, and the public key as JWK.
record TestKey, kid : String, alg : JWT::Algorithm, pem : String, jwk : JSON::Any do
  def self.load(name : String, alg : JWT::Algorithm) : TestKey
    dir = "#{__DIR__}/fixtures"
    new(name, alg, File.read("#{dir}/#{name}.pem"), JSON.parse(File.read("#{dir}/#{name}.json")))
  end

  # The public key as PEM, as a signer of HS256 with alg confusion would use it.
  def public_pem : String
    OpenSSL::PKey.read(pem).public_key.to_pem
  end
end

RSA1  = TestKey.load("rsa1", :rs256)
RSA2  = TestKey.load("rsa2", :rs256)
EC256 = TestKey.load("ec256", :es256)
EC384 = TestKey.load("ec384", :es384)

CLIENT_ID     = "client"
CLIENT_SECRET = "s3cret"
REDIRECT_URI  = "http://app.test/callback"

# An OpenID Connect provider on `127.0.0.1` with discovery, a key set and a token endpoint.
#
# `#authorize` stands in for the login page: it takes the query of an authorization URI and
# returns a code. The token endpoint checks the client, the code and the PKCE verifier, and
# answers with an ID token signed by `#signing_key`, whose claims `#claims` may change.
class FakeProvider
  # A code handed out by `#authorize`, with what the authorization request carried.
  record Grant, challenge : String, nonce : String, redirect_uri : String

  getter issuer : String
  property keys : Array(TestKey) = [RSA1, EC256, EC384]
  property signing_key : TestKey = RSA1
  # The issuer named in discovery, `#issuer` by default.
  property discovery_issuer : String?
  property algorithms = %w[RS256 ES256 ES384]
  property auth_methods = %w[client_secret_basic client_secret_post]
  # Changes the claims of the next ID tokens, after the defaults are set.
  property claims : Proc(Hash(String, JSON::Any), Nil) = ->(_claims : Hash(String, JSON::Any)) { }
  # Changes the header of the next ID tokens.
  property sign : Proc(Hash(String, JSON::Any), String)?
  property token_status : HTTP::Status? = nil
  getter discoveries = 0
  getter key_fetches = 0
  # How the client authenticated at the token endpoint, `basic` or `post`.
  getter client_auth : String?

  @grants = {} of String => Grant

  def initialize
    @server = HTTP::Server.new { |context| handle(context) }
    address = @server.bind_tcp("127.0.0.1", 0)
    @issuer = "http://127.0.0.1:#{address.port}"
    spawn { @server.listen unless @server.closed? }
  end

  def close : Nil
    @server.close
  end

  def provider(issuer : String = @issuer, scopes : String = OIDC::Provider::DEFAULT_SCOPES) : OIDC::Provider
    OIDC::Provider.new(issuer, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, scopes)
  end

  # The login page: checks the authorization request and returns a code.
  def authorize(uri : String) : String
    params = URI.parse(uri).query_params
    raise "wrong client" unless params["client_id"] == CLIENT_ID && params["response_type"] == "code"
    raise "no S256" unless params["code_challenge_method"] == "S256"
    code = OIDC.random_token
    @grants[code] = Grant.new(params["code_challenge"], params["nonce"], params["redirect_uri"])
    code
  end

  # A signed ID token with *nonce* and the default claims, changed by `#claims`.
  def id_token(nonce : String, now : Time = Time.utc) : String
    claims = {
      "iss"            => JSON::Any.new(@issuer),
      "sub"            => JSON::Any.new("user-1"),
      "aud"            => JSON::Any.new(CLIENT_ID),
      "exp"            => JSON::Any.new((now + 5.minutes).to_unix),
      "iat"            => JSON::Any.new(now.to_unix),
      "nonce"          => JSON::Any.new(nonce),
      "email"          => JSON::Any.new("ada@example.com"),
      "email_verified" => JSON::Any.new(true),
      "name"           => JSON::Any.new("Ada"),
    }
    @claims.call(claims)
    if sign = @sign
      sign.call(claims)
    else
      JWT.encode(claims, @signing_key.pem, @signing_key.alg, kid: @signing_key.kid)
    end
  end

  private def handle(context : HTTP::Server::Context) : Nil
    response = context.response
    case context.request.path
    when "/.well-known/openid-configuration"
      @discoveries += 1
      response.content_type = "application/json"
      {
        issuer:                                @discovery_issuer || @issuer,
        authorization_endpoint:                "#{@issuer}/authorize?prompt=login",
        token_endpoint:                        "#{@issuer}/token",
        jwks_uri:                              "#{@issuer}/jwks",
        id_token_signing_alg_values_supported: @algorithms,
        token_endpoint_auth_methods_supported: @auth_methods,
      }.to_json(response)
    when "/jwks"
      @key_fetches += 1
      response.content_type = "application/json"
      {keys: @keys.map(&.jwk)}.to_json(response)
    when "/token"
      token(context)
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
    form = URI::Params.parse(context.request.body.try(&.gets_to_end) || "")
    unless client_authenticated?(context.request, form)
      response.status = :unauthorized
      {error: "invalid_client"}.to_json(response)
      return
    end
    grant = @grants.delete(form["code"]? || "")
    verifier = form["code_verifier"]? || ""
    unless grant && form["grant_type"]? == "authorization_code" && form["redirect_uri"]? == grant.redirect_uri &&
           OIDC::PKCE.challenge(verifier) == grant.challenge
      response.status = :bad_request
      {error: "invalid_grant"}.to_json(response)
      return
    end
    {access_token: "at", token_type: "Bearer", expires_in: 300, id_token: id_token(grant.nonce)}.to_json(response)
  end

  private def client_authenticated?(request : HTTP::Request, form : URI::Params) : Bool
    if header = request.headers["Authorization"]?
      @client_auth = "basic"
      header == "Basic #{Base64.strict_encode("#{CLIENT_ID}:#{CLIENT_SECRET}")}"
    else
      @client_auth = "post"
      form["client_id"]? == CLIENT_ID && form["client_secret"]? == CLIENT_SECRET
    end
  end
end

def with_fake(&)
  fake = FakeProvider.new
  yield fake
ensure
  fake.try &.close
end

# Logs in at *provider* through *fake* and returns the claims.
def login(fake : FakeProvider, provider : OIDC::Provider, now : Time = Time.utc) : OIDC::Claims
  state, nonce, verifier = OIDC.random_token, OIDC.random_token, OIDC::PKCE.verifier
  code = fake.authorize(provider.authorize_uri(state, nonce, verifier))
  provider.exchange(code, verifier, nonce, now)
end
