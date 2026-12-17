# The part of a provider's discovery document (OpenID Connect Discovery 1.0, section 3, and
# RFC 8414, section 2) that the authorization code flow needs.
struct Radbas::OIDC::Metadata
  include JSON::Serializable

  getter issuer : String
  getter authorization_endpoint : String
  getter token_endpoint : String
  getter jwks_uri : String
  # Recommended, not required: `Provider#userinfo` needs it.
  getter userinfo_endpoint : String?
  # Where to log out (OpenID Connect RP-Initiated Logout 1.0): `Provider#logout_uri` needs it.
  getter end_session_endpoint : String?
  # Required by the specification. Every provider must support RS256, so it is the fallback.
  getter id_token_signing_alg_values_supported : Array(String) = ["RS256"]
  # Without it, the specification's default applies: `client_secret_basic`.
  getter token_endpoint_auth_methods_supported : Array(String) = ["client_secret_basic"]
  # The PKCE methods, if the provider names them (RFC 8414). Must include `S256` then.
  getter code_challenge_methods_supported : Array(String)?
  # Whether the authorization response carries `iss` (RFC 9207).
  getter? authorization_response_iss_parameter_supported : Bool = false

  # Every endpoint the provider names.
  def endpoints : Array(String)
    [
      @authorization_endpoint,
      @token_endpoint,
      @jwks_uri,
      @userinfo_endpoint,
      @end_session_endpoint,
    ].compact
  end

  # Raises `DiscoveryError` unless the document names *issuer*, every endpoint uses https (http
  # only on a loopback host), and PKCE with `S256` is offered, if the methods are named.
  def validate(issuer : String) : self
    unless @issuer == issuer
      raise DiscoveryError.new("discovery names the issuer #{@issuer}, expected #{issuer}")
    end
    endpoints.each do |endpoint|
      raise DiscoveryError.new("discovery names an endpoint without https: #{endpoint}") unless Transport.secure?(endpoint)
    end
    if (methods = @code_challenge_methods_supported) && !methods.includes?("S256")
      raise DiscoveryError.new("the provider doesn't support PKCE with S256")
    end
    self
  end

  # Whether the provider offers `client_secret_post` but not `client_secret_basic`.
  def client_secret_post? : Bool
    methods = @token_endpoint_auth_methods_supported
    methods.includes?("client_secret_post") && !methods.includes?("client_secret_basic")
  end
end
