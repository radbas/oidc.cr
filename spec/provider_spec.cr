require "./spec_helper"

# Verifies an ID token from *fake* directly, as `#exchange` would after the code exchange.
private def verify(fake : FakeProvider, provider : OIDC::Provider, nonce = "n", now = Time.utc) : OIDC::Claims
  provider.verify(fake.id_token("n"), nonce, now)
end

private def refuses(fake : FakeProvider, message : String, &change : Hash(String, JSON::Any) ->) : Nil
  fake.claims = change
  expect_raises(OIDC::VerificationError, message) { verify(fake, fake.provider) }
end

describe OIDC::Provider do
  it "logs in with the authorization code flow and PKCE" do
    with_fake do |fake|
      provider = fake.provider
      request = OIDC::AuthorizationRequest.new("the-state", "the-nonce")
      uri = URI.parse(provider.authorize_uri(request))
      uri.path.should eq "/authorize"
      params = uri.query_params
      params["prompt"].should eq "login" # kept from the endpoint
      params["response_type"].should eq "code"
      params["client_id"].should eq CLIENT_ID
      params["redirect_uri"].should eq REDIRECT_URI
      params["scope"].should eq "openid email profile"
      params["state"].should eq "the-state"
      params["nonce"].should eq "the-nonce"
      params["code_challenge"].should eq OIDC::PKCE.challenge(request.verifier)
      params["code_challenge_method"].should eq "S256"

      login = provider.callback(fake.authorize(uri.to_s), request)
      claims = login.claims
      claims.issuer.should eq fake.issuer
      claims.subject.should eq "user-1"
      claims.email.should eq "ada@example.com"
      claims.email_verified?.should be_true
      claims.name.should eq "Ada"
      claims.raw["aud"].should eq CLIENT_ID
      tokens = login.tokens
      tokens.access_token.should eq "at"
      tokens.token_type.should eq "Bearer"
      tokens.refresh_token.should eq "rt"
      tokens.expires_in.should eq 300
      tokens.scope.should be_nil
      provider.verify(tokens.id_token, "the-nonce").subject.should eq "user-1"
      fake.client_auth.should eq "basic" # with the secret form-urlencoded
      fake.discoveries.should eq 1
      fake.key_fetches.should eq 1

      login(fake, provider)
      fake.discoveries.should eq 1 # cached
      fake.key_fetches.should eq 1
    end
  end

  it "adds extra parameters to the authorization request, but not the flow's own" do
    with_fake do |fake|
      provider = fake.provider
      request = OIDC::AuthorizationRequest.new("the-state", "the-nonce")
      uri = provider.authorize_uri(request, {"identity_provider" => "Google", "prompt" => "none"})
      params = URI.parse(uri).query_params
      params["identity_provider"].should eq "Google"
      params["prompt"].should eq "none" # replaces the endpoint's own
      params["state"].should eq "the-state"

      OIDC::Provider::RESERVED_PARAMETERS.each do |name|
        expect_raises(ArgumentError, "#{name} is set by the authorization request") do
          provider.authorize_uri(request, {name => "x"})
        end
      end
    end
  end

  it "authenticates with client_secret_post if that is all the provider offers" do
    with_fake do |fake|
      fake.auth_methods = %w[client_secret_post]
      login(fake, fake.provider)
      fake.client_auth.should eq "post"
    end
  end

  it "logs in as a public client, with PKCE alone" do
    with_fake do |fake|
      login(fake, fake.provider(secret: nil)).claims.subject.should eq "user-1"
      fake.client_auth.should eq "none"
    end
  end

  it "checks the issuer of the authorization response (RFC 9207)" do
    with_fake do |fake|
      fake.iss_parameter = true
      provider = fake.provider
      login(fake, provider).claims.subject.should eq "user-1"

      request = OIDC::AuthorizationRequest.new
      params = fake.authorize(provider.authorize_uri(request))
      params["iss"] = "https://evil.example.com"
      expect_raises(OIDC::VerificationError, "wrong issuer") { provider.callback(params, request) }
      params.delete("iss")
      expect_raises(OIDC::VerificationError, "no issuer") { provider.callback(params, request) }
    end
  end

  it "refuses a callback with a wrong state or without a code" do
    with_fake do |fake|
      provider = fake.provider
      request = OIDC::AuthorizationRequest.new
      params = fake.authorize(provider.authorize_uri(request))
      expect_raises(OIDC::VerificationError, "wrong state") do
        provider.callback(params, OIDC::AuthorizationRequest.new)
      end
      params.delete("state")
      expect_raises(OIDC::VerificationError, "wrong state") { provider.callback(params, request) }
      expect_raises(OIDC::VerificationError, "no code") do
        provider.callback(URI::Params{"state" => request.state}, request)
      end
    end
  end

  it "raises an AuthorizationError for an error response" do
    with_fake do |fake|
      request = OIDC::AuthorizationRequest.new
      params = URI::Params{"state" => request.state, "error" => "access_denied", "error_description" => "declined"}
      error = expect_raises(OIDC::AuthorizationError, "access_denied: declined") do
        fake.provider.callback(params, request)
      end
      error.error.should eq "access_denied"
      error.description.should eq "declined"
      # the state is checked first: an error can't be forged without it
      params["state"] = "other"
      expect_raises(OIDC::VerificationError, "wrong state") { fake.provider.callback(params, request) }
    end
  end

  it "checks the token type and reads expires_in leniently" do
    with_fake do |fake|
      fake.token_type = "bearer"
      fake.expires_in = JSON::Any.new("3600")
      login(fake, fake.provider).tokens.expires_in.should eq 3600

      fake.token_type = "mac"
      expect_raises(OIDC::ProviderError, "token type mac") { login(fake, fake.provider) }
    end
  end

  it "requests the UserInfo endpoint with the access token" do
    with_fake do |fake|
      provider = fake.provider
      login = login(fake, provider)
      info = provider.userinfo(login)
      fake.userinfo_authorization.should eq "Bearer at"
      info.subject.should eq "user-1"
      info.email.should eq "ada@example.com"
      info.email_verified?.should be_true
      info.name.should eq "Ada"
      info.raw["sub"].should eq "user-1"
      provider.userinfo("at", "user-1").subject.should eq "user-1"
    end
  end

  it "refuses UserInfo about another user (Core 5.3.2)" do
    with_fake do |fake|
      provider = fake.provider
      login = login(fake, provider)
      fake.userinfo_body = %({"sub": "user-2"})
      expect_raises(OIDC::VerificationError, "subject") { provider.userinfo(login) }
      fake.userinfo_body = %({"email": "ada@example.com"})
      expect_raises(OIDC::VerificationError, "subject") { provider.userinfo(login) }
      fake.userinfo_body = %({"sub": 1})
      expect_raises(OIDC::VerificationError, "subject") { provider.userinfo(login) }
    end
  end

  it "raises a ProviderError when the UserInfo request fails" do
    with_fake do |fake|
      provider = fake.provider
      expect_raises(OIDC::ProviderError, %(answered 401 (Bearer error="invalid_token"))) { provider.userinfo("other", "user-1") }
      fake.userinfo_body = "[]"
      expect_raises(OIDC::ProviderError, "not an object") { provider.userinfo("at", "user-1") }
      fake.userinfo_body = "{"
      expect_raises(OIDC::ProviderError, "malformed") { provider.userinfo("at", "user-1") }
      fake.userinfo_content_type = "application/jwt"
      expect_raises(OIDC::ProviderError, "not supported") { provider.userinfo("at", "user-1") }
    end
  end

  it "raises a ProviderError without a UserInfo endpoint" do
    with_fake do |fake|
      fake.userinfo = false
      expect_raises(OIDC::ProviderError, "no UserInfo endpoint") { fake.provider.userinfo("at", "user-1") }
    end
  end

  it "verifies ES256 and ES384 tokens" do
    with_fake do |fake|
      [EC256, EC384].each do |key|
        fake.signing_key = key
        verify(fake, fake.provider).subject.should eq "user-1"
      end
    end
  end

  it "fetches the key set again for a rotated key, at most once per refresh interval" do
    with_fake do |fake|
      provider = fake.provider
      now = Time.utc
      login(fake, provider, now)
      fake.keys = [RSA2]
      fake.signing_key = RSA2

      expect_raises(OIDC::VerificationError, "no key") { verify(fake, provider, now: now + 9.seconds) }
      fake.key_fetches.should eq 1
      verify(fake, provider, now: now + 10.seconds).subject.should eq "user-1"
      fake.key_fetches.should eq 2
    end
  end

  it "fetches the key set again once it is an hour old, so a withdrawn key isn't trusted" do
    with_fake do |fake|
      provider = fake.provider
      now = Time.utc
      fake.claims = ->(claims : Hash(String, JSON::Any)) { claims["exp"] = JSON::Any.new((now + 2.hours).to_unix); nil }
      verify(fake, provider, now: now)
      verify(fake, provider, now: now + 59.minutes)
      fake.key_fetches.should eq 1

      fake.keys = [RSA2] # RSA1 withdrawn
      expect_raises(OIDC::VerificationError, "no key") { verify(fake, provider, now: now + 1.hour) }
      fake.key_fetches.should eq 2
    end
  end

  it "refuses an unknown key" do
    with_fake do |fake|
      fake.keys = [RSA1]
      fake.signing_key = RSA2
      provider = fake.provider
      expect_raises(OIDC::VerificationError, "no key") { verify(fake, provider) }
      expect_raises(OIDC::VerificationError, "no key") { verify(fake, provider) }
      fake.key_fetches.should eq 1
    end
  end

  it "ignores keys it can't use, as the OpenID conformance suite publishes them (RFC 7517, section 5)" do
    with_fake do |fake|
      # from the suite's AddUnusableKeysToServerPublicJwks
      fake.extra_jwks = [
        %({"kty": "AKP", "alg": "ML-DSA-9999", "kid": "pq", "use": "sig", "pub": "cHVi"}),
        %({"kty": "OIDF-CONFORMANCE-UNSUPPORTED", "alg": "OIDF-CONFORMANCE-UNSUPPORTED", "kid": "kty", "use": "sig"}),
        %({"kty": "RSA", "alg": "RS9999", "kid": "rsa", "use": "sig", "n": "#{RSA2.jwk["n"]}", "e": "AQAB"}),
        %({"kty": "EC", "crv": "P-256", "alg": "ES9999", "kid": "ec", "use": "sig", "x": "#{EC256.jwk["x"]}", "y": "#{EC256.jwk["y"]}"}),
        %({"kty": "EC", "crv": "P-9999", "kid": "crv", "use": "sig", "x": "#{EC256.jwk["x"]}", "y": "#{EC256.jwk["y"]}"}),
      ].map { |json| JSON.parse(json) }
      fake.keys = [RSA1]
      verify(fake, fake.provider).subject.should eq "user-1"
      # without a kid, RSA1 is still the only key that fits
      fake.sign = ->(claims : Hash(String, JSON::Any)) { JWT.encode(claims, RSA1.pem, :rs256) }
      verify(fake, fake.provider).subject.should eq "user-1"
    end
  end

  it "refuses a key whose type doesn't fit the algorithm" do
    with_fake do |fake|
      # an RS256 token naming the EC key
      fake.sign = ->(claims : Hash(String, JSON::Any)) { JWT.encode(claims, RSA1.pem, :rs256, kid: EC256.kid) }
      expect_raises(OIDC::VerificationError, "no key") { verify(fake, fake.provider) }
    end
  end

  it "refuses a wrong issuer, audience, authorized party or nonce" do
    with_fake do |fake|
      refuses(fake, "wrong issuer") { |claims| claims["iss"] = JSON::Any.new("https://evil.example.com") }
      refuses(fake, "wrong audience") { |claims| claims["aud"] = JSON::Any.new("other") }
      refuses(fake, "wrong audience", &.delete("aud"))
      refuses(fake, "wrong authorized party") do |claims|
        claims["aud"] = JSON::Any.new([JSON::Any.new(CLIENT_ID), JSON::Any.new("other")])
      end
      refuses(fake, "wrong authorized party") do |claims|
        claims["aud"] = JSON::Any.new([JSON::Any.new(CLIENT_ID), JSON::Any.new("other")])
        claims["azp"] = JSON::Any.new("other")
      end
      refuses(fake, "no subject", &.delete("sub"))
      refuses(fake, "no nonce", &.delete("nonce"))
      refuses(fake, "wrong nonce") { |claims| claims["nonce"] = JSON::Any.new("other") }

      fake.claims = ->(claims : Hash(String, JSON::Any)) do
        claims["aud"] = JSON::Any.new([JSON::Any.new(CLIENT_ID), JSON::Any.new("other")])
        claims["azp"] = JSON::Any.new(CLIENT_ID)
        nil
      end
      verify(fake, fake.provider).subject.should eq "user-1"
    end
  end

  it "refuses an expired token, or one from the future, with a minute of leeway" do
    with_fake do |fake|
      now = Time.utc
      provider = fake.provider
      token = fake.id_token("n", now)
      provider.verify(token, "n", now + 5.minutes + 59.seconds).subject.should eq "user-1"
      expect_raises(OIDC::VerificationError, "expired") { provider.verify(token, "n", now + 6.minutes) }
      provider.verify(token, "n", now - 59.seconds).subject.should eq "user-1"
      expect_raises(OIDC::VerificationError, "issued in the future") { provider.verify(token, "n", now - 61.seconds) }
      refuses(fake, "no expiry", &.delete("exp"))
      refuses(fake, "no issue time", &.delete("iat"))
      refuses(fake, "not valid yet") { |claims| claims["nbf"] = JSON::Any.new((now + 2.minutes).to_unix) }
    end
  end

  it "refuses alg none, HS256 signed with the public key, and algorithms the provider doesn't offer" do
    with_fake do |fake|
      fake.sign = ->(claims : Hash(String, JSON::Any)) { JWT.encode(claims, "", :none, kid: RSA1.kid) }
      expect_raises(OIDC::VerificationError, %(algorithm "none")) { verify(fake, fake.provider) }

      fake.sign = ->(claims : Hash(String, JSON::Any)) { JWT.encode(claims, RSA1.public_pem, :hs256, kid: RSA1.kid) }
      expect_raises(OIDC::VerificationError, %(algorithm "HS256")) { verify(fake, fake.provider) }

      fake.sign = nil
      fake.algorithms = %w[ES256]
      expect_raises(OIDC::VerificationError, %(algorithm "RS256")) { verify(fake, fake.provider) }
    end
  end

  it "refuses critical header parameters" do
    with_fake do |fake|
      fake.sign = ->(claims : Hash(String, JSON::Any)) { JWT.encode(claims, RSA1.pem, :rs256, kid: RSA1.kid, crit: ["exp"]) }
      expect_raises(OIDC::VerificationError, "critical") { verify(fake, fake.provider) }
    end
  end

  it "refuses a forged signature and malformed tokens" do
    with_fake do |fake|
      provider = fake.provider
      header, payload, _ = fake.id_token("n").split('.')
      _, _, other = JWT.encode({"x" => 1}, RSA1.pem, :rs256, kid: RSA1.kid).split('.')
      expect_raises(OIDC::VerificationError, "Signature verification failed") do
        provider.verify("#{header}.#{payload}.#{other}", "n")
      end
      expect_raises(OIDC::VerificationError, "segments") { provider.verify("a.b", "n") }
      expect_raises(OIDC::VerificationError, "Base64") { provider.verify("!!.b.c", "n") }
    end
  end

  it "refuses a wrong PKCE verifier or a used code" do
    with_fake do |fake|
      provider = fake.provider
      request = OIDC::AuthorizationRequest.new
      code = fake.authorize(provider.authorize_uri(request))["code"]
      expect_raises(OIDC::VerificationError, "invalid_grant: the code is invalid") do
        provider.exchange(code, OIDC::PKCE.verifier, request.nonce)
      end
      expect_raises(OIDC::VerificationError, "invalid_grant") { provider.exchange(code, request.verifier, request.nonce) }
    end
  end

  it "raises a ProviderError when the token endpoint fails" do
    with_fake do |fake|
      provider = fake.provider
      request = OIDC::AuthorizationRequest.new
      code = fake.authorize(provider.authorize_uri(request))["code"]
      fake.token_status = :internal_server_error
      expect_raises(OIDC::ProviderError, "answered 500") { provider.exchange(code, request.verifier, request.nonce) }
      fake.token_status = :ok # no body
      expect_raises(OIDC::ProviderError, "malformed") { provider.exchange(code, request.verifier, request.nonce) }
    end
  end

  it "refuses a provider that names another issuer in discovery" do
    with_fake do |fake|
      fake.discovery_issuer = "https://evil.example.com"
      expect_raises(OIDC::DiscoveryError, "expected #{fake.issuer}") { fake.provider.discover }
      # the trailing slash matters too
      fake.discovery_issuer = nil
      expect_raises(OIDC::DiscoveryError, "names the issuer") { fake.provider("#{fake.issuer}/").discover }
    end
  end

  it "needs https, except on loopback hosts" do
    expect_raises(ArgumentError, "https") { OIDC::Provider.new("http://login.example.com", "c", nil, "https://b.example") }
    expect_raises(ArgumentError, "https") { OIDC::Provider.new("login.example.com", "c", nil, "https://b.example") }
    OIDC::Provider.new("http://localhost:8080/realms/x", "c", nil, "https://b.example")
    OIDC::Provider.new("http://[::1]:8080", "c", nil, "https://b.example")
    with_fake do |fake|
      fake.endpoint_base = "http://login.example.com"
      expect_raises(OIDC::DiscoveryError, "without https") { fake.provider.discover }
    end
  end

  it "needs https for the UserInfo endpoint too" do
    with_fake do |fake|
      fake.userinfo_url = "http://login.example.com/userinfo"
      expect_raises(OIDC::DiscoveryError, "without https: http://login.example.com/userinfo") { fake.provider.discover }
    end
  end

  it "needs PKCE with S256, if the provider names its methods" do
    with_fake do |fake|
      fake.challenge_methods = %w[plain]
      expect_raises(OIDC::DiscoveryError, "S256") { fake.provider.discover }
      fake.challenge_methods = nil
      login(fake, fake.provider).claims.subject.should eq "user-1"
    end
  end

  it "discovers lazily and tries again after a failure" do
    fake = FakeProvider.new
    issuer = fake.issuer
    fake.close
    provider = OIDC::Provider.new(issuer, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI)
    expect_raises(OIDC::DiscoveryError, "can't be reached") { provider.authorize_uri(OIDC::AuthorizationRequest.new) }
    expect_raises(OIDC::ProviderError) { provider.discover }
  end

  it "needs the openid scope" do
    expect_raises(ArgumentError, "openid") { OIDC::Provider.new("https://a.example", "c", "s", "https://b.example", "email") }
  end

  it "keeps the client secret out of inspect" do
    provider = OIDC::Provider.new("https://a.example", "c", CLIENT_SECRET, "https://b.example")
    provider.inspect.should_not contain CLIENT_SECRET
    provider.pretty_inspect.should_not contain CLIENT_SECRET
  end
end

describe OIDC::AuthorizationRequest do
  it "is random and survives JSON" do
    request = OIDC::AuthorizationRequest.new
    {request.state, request.nonce, request.verifier}.to_set.size.should eq 3
    request.verifier.size.should eq 43
    OIDC::AuthorizationRequest.from_json(request.to_json).should eq request
  end
end

describe OIDC::PKCE do
  it "derives the S256 challenge" do
    # RFC 7636, appendix B
    OIDC::PKCE.challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").should eq "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    OIDC::PKCE.verifier.size.should eq 43
  end
end

describe OIDC::Claims do
  it "counts a missing email_verified as false" do
    OIDC::Claims.new(JSON.parse(%({"email_verified": false}))).email_verified?.should be_false
    OIDC::Claims.new(JSON.parse(%({}))).email_verified?.should be_false
    OIDC::Claims.new(JSON.parse(%({"email_verified": "true"}))).email_verified?.should be_true
    OIDC::Claims.new(JSON.parse(%({}))).email.should be_nil
  end
end
