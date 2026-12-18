require "./spec_helper"
require "../src/radbas-oidc/spec"

# The query the fake provider sends back for *request*.
private def callback_params(provider : OIDC::FakeProvider, request : OIDC::AuthorizationRequest) : URI::Params
  URI::Params{"state" => request.state, "code" => provider.code(request.state)}
end

describe OIDC::FakeProvider do
  it "logs in from the authorization URI through the callback" do
    provider = OIDC::FakeProvider.new
    request = OIDC::AuthorizationRequest.new
    uri = provider.authorize_uri(request)
    uri.to_s.should start_with "https://idp.example.com/authorize?"
    uri.query_params["client_id"].should eq "client"

    login = provider.callback(callback_params(provider, request), request)
    claims = login.claims
    claims.issuer.should eq "https://idp.example.com"
    claims.subject.should eq "248289761001"
    claims.raw["aud"].should eq "client"
    claims.raw["nonce"].should eq request.nonce
    claims.email.should eq "john@example.com"
    claims.email_verified?.should be_true
    login.tokens.token_type.should eq "Bearer"
    login.tokens.refresh_token.should be_nil
  end

  it "logs in with the given issuer, client and claims" do
    provider = OIDC::FakeProvider.new("http://localhost:9000/realm/", "app", "http://localhost:8080/callback")
    provider.subject = "john"
    provider.email = nil
    provider.email_verified = false
    provider.claims = {"name" => JSON::Any.new("John Doe"), "aud" => JSON::Any.new("other")}
    request = OIDC::AuthorizationRequest.new
    uri = provider.authorize_uri(request, {"prompt" => "login"})
    uri.to_s.should start_with "http://localhost:9000/realm/authorize?"
    uri.query_params["redirect_uri"].should eq "http://localhost:8080/callback"
    uri.query_params["prompt"].should eq "login"

    claims = provider.callback(callback_params(provider, request), request).claims
    claims.issuer.should eq "http://localhost:9000/realm/"
    claims.subject.should eq "john"
    claims.email.should be_nil
    claims.raw["email"]?.should be_nil
    claims.email_verified?.should be_false
    claims.name.should eq "John Doe"
    claims.raw["aud"].should eq "other"
  end

  it "has no UserInfo or end session endpoint" do
    provider = OIDC::FakeProvider.new
    provider.discover.userinfo_endpoint.should be_nil
    provider.logout_uri.should be_nil
  end

  it "takes a code once" do
    provider = OIDC::FakeProvider.new
    request = OIDC::AuthorizationRequest.new
    provider.authorize_uri(request)
    params = callback_params(provider, request)
    provider.callback(params, request)
    expect_raises(OIDC::VerificationError, "invalid_grant") { provider.callback(params, request) }
  end

  it "refuses a code without an authorization request" do
    provider = OIDC::FakeProvider.new
    request = OIDC::AuthorizationRequest.new
    expect_raises(OIDC::VerificationError, "invalid_grant") do
      provider.callback(callback_params(provider, request), request)
    end
    expect_raises(OIDC::VerificationError, "invalid_grant") do
      provider.exchange(request.state, request.verifier, request.nonce)
    end
  end

  it "refuses a wrong verifier" do
    provider = OIDC::FakeProvider.new
    request = OIDC::AuthorizationRequest.new
    provider.authorize_uri(request)
    expect_raises(OIDC::VerificationError, "invalid_grant") do
      provider.exchange(provider.code(request.state), OIDC::PKCE.verifier, request.nonce)
    end
  end

  it "refuses a wrong nonce" do
    provider = OIDC::FakeProvider.new
    request = OIDC::AuthorizationRequest.new
    provider.authorize_uri(request)
    expect_raises(OIDC::VerificationError, "wrong nonce") do
      provider.exchange(provider.code(request.state), request.verifier, OIDC.random_token)
    end
  end

  it "runs the callback checks of the library" do
    provider = OIDC::FakeProvider.new
    request = OIDC::AuthorizationRequest.new
    provider.authorize_uri(request)
    params = callback_params(provider, request)
    params["state"] = OIDC.random_token
    expect_raises(OIDC::VerificationError, "wrong state") { provider.callback(params, request) }
    expect_raises(OIDC::AuthorizationError, "access_denied") do
      provider.callback(URI::Params{"state" => request.state, "error" => "access_denied"}, request)
    end
  end

  it "raises the error while it is set" do
    provider = OIDC::FakeProvider.new
    request = OIDC::AuthorizationRequest.new
    provider.authorize_uri(request)
    params = callback_params(provider, request)
    provider.error = OIDC::ProviderError.new("the provider is down")
    expect_raises(OIDC::ProviderError, "the provider is down") { provider.discover }
    expect_raises(OIDC::ProviderError, "the provider is down") { provider.authorize_uri(request) }
    expect_raises(OIDC::ProviderError, "the provider is down") { provider.callback(params, request) }
    expect_raises(OIDC::ProviderError, "the provider is down") do
      provider.exchange(params["code"], request.verifier, request.nonce)
    end

    provider.error = nil
    provider.callback(params, request).claims.subject.should eq "248289761001"
  end
end
