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
      state, nonce, verifier = "the-state", "the-nonce", OIDC::PKCE.verifier
      uri = URI.parse(provider.authorize_uri(state, nonce, verifier))
      uri.path.should eq "/authorize"
      params = uri.query_params
      params["prompt"].should eq "login" # kept from the endpoint
      params["client_id"].should eq CLIENT_ID
      params["redirect_uri"].should eq REDIRECT_URI
      params["scope"].should eq "openid email profile"
      params["state"].should eq state
      params["nonce"].should eq nonce
      params["code_challenge"].should eq OIDC::PKCE.challenge(verifier)
      params["code_challenge_method"].should eq "S256"

      claims = provider.exchange(fake.authorize(uri.to_s), verifier, nonce)
      claims.issuer.should eq fake.issuer
      claims.subject.should eq "user-1"
      claims.email.should eq "ada@example.com"
      claims.email_verified?.should be_true
      claims.name.should eq "Ada"
      claims.raw["aud"].should eq CLIENT_ID
      fake.client_auth.should eq "basic"
      fake.discoveries.should eq 1
      fake.key_fetches.should eq 1

      login(fake, provider)
      fake.discoveries.should eq 1 # cached
      fake.key_fetches.should eq 1
    end
  end

  it "authenticates with client_secret_post if that is all the provider offers" do
    with_fake do |fake|
      fake.auth_methods = %w[client_secret_post]
      login(fake, fake.provider)
      fake.client_auth.should eq "post"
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

  it "fetches the key set again for a rotated key, at most once a minute" do
    with_fake do |fake|
      provider = fake.provider
      now = Time.utc
      login(fake, provider, now)
      fake.keys = [RSA2]
      fake.signing_key = RSA2

      expect_raises(OIDC::VerificationError, "no key") { verify(fake, provider, now: now + 59.seconds) }
      fake.key_fetches.should eq 1
      verify(fake, provider, now: now + 1.minute).subject.should eq "user-1"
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

  it "refuses a forged signature and malformed tokens" do
    with_fake do |fake|
      provider = fake.provider
      header, payload, _ = fake.id_token("n").split('.')
      _, _, other = JWT.encode({"x" => 1}, RSA1.pem, :rs256, kid: RSA1.kid).split('.')
      expect_raises(OIDC::VerificationError, "Signature verification failed") do
        provider.verify("#{header}.#{payload}.#{other}", "n")
      end
      expect_raises(OIDC::VerificationError, "not a signed JWT") { provider.verify("a.b", "n") }
      expect_raises(OIDC::VerificationError, "malformed header") { provider.verify("!!.b.c", "n") }
    end
  end

  it "refuses a wrong PKCE verifier or a used code" do
    with_fake do |fake|
      provider = fake.provider
      nonce, verifier = "n", OIDC::PKCE.verifier
      code = fake.authorize(provider.authorize_uri("s", nonce, verifier))
      expect_raises(OIDC::VerificationError, "invalid_grant") { provider.exchange(code, OIDC::PKCE.verifier, nonce) }
      expect_raises(OIDC::VerificationError, "invalid_grant") { provider.exchange(code, verifier, nonce) }
    end
  end

  it "raises a ProviderError when the token endpoint fails" do
    with_fake do |fake|
      provider = fake.provider
      code = fake.authorize(provider.authorize_uri("s", "n", "v"))
      fake.token_status = :internal_server_error
      expect_raises(OIDC::ProviderError, "answered 500") { provider.exchange(code, "v", "n") }
      fake.token_status = :ok # no body
      expect_raises(OIDC::ProviderError, "malformed") { provider.exchange(code, "v", "n") }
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

  it "discovers lazily and tries again after a failure" do
    fake = FakeProvider.new
    issuer = fake.issuer
    fake.close
    provider = OIDC::Provider.new(issuer, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI)
    expect_raises(OIDC::DiscoveryError, "can't be reached") { provider.authorize_uri("s", "n", "v") }
    expect_raises(OIDC::ProviderError) { provider.discover }
  end

  it "needs the openid scope" do
    expect_raises(ArgumentError, "openid") { OIDC::Provider.new("https://a.example", "c", "s", "https://b.example", "email") }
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
