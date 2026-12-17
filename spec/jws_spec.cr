require "./spec_helper"

# Signed with the fixture keys by the openssl CLI, to check the verifier against another signer:
# {"alg":"<alg>","kid":"<kid>"}.{"iss":"john"}
VECTORS = [RSA1, EC256, EC384].to_h { |key| {key, File.read("#{__DIR__}/fixtures/#{key.kid}.jws").chomp} }

private def public_key(jwk : JSON::Any) : OIDC::JWS::PublicKey
  (OIDC::JWS::JWK.parse?(jwk) || raise "unparsable JWK").public_key
end

private def decode(token : String, key : TestKey) : JSON::Any
  OIDC::JWS.decode(token) { public_key(key.jwk) }
end

# *jwk* with *member* replaced by *bytes*.
private def with_member(jwk : JSON::Any, member : String, & : Bytes -> Bytes) : JSON::Any
  hash = jwk.as_h.dup
  hash[member] = JSON::Any.new(Base64.urlsafe_encode(yield(OIDC::JWS.base64url(hash[member].as_s)), padding: false))
  JSON::Any.new(hash)
end

private def zero_and(bytes : Bytes) : Bytes
  result = Bytes.new(bytes.size + 1)
  bytes.copy_to(result + 1)
  result
end

private def replace_signature(token : String, signature : Bytes) : String
  "#{token.rpartition('.')[0]}.#{Base64.urlsafe_encode(signature, padding: false)}"
end

describe OIDC::JWS do
  it "verifies tokens signed by openssl" do
    VECTORS.each do |key, token|
      decode(token, key)["iss"].should eq "john"
    end
  end

  it "verifies tokens with every RSA algorithm" do
    %w[RS256 RS384 RS512].each do |alg|
      decode(sign_jwt({"iss" => "john"}, alg: alg), RSA1)["iss"].should eq "john"
    end
  end

  it "refuses a signature by another key, or with another key type" do
    expect_raises(OIDC::JWS::Error, "signature verification failed") { decode(VECTORS[RSA1], RSA2) }
    expect_raises(OIDC::JWS::Error, "signature verification failed") do
      decode(VECTORS[EC256].sub("eyJpc3MiOiJqb2huIn0", "eyJpc3MiOiJldmUifQ"), EC256)
    end
    expect_raises(OIDC::JWS::Error, "needs an RSA key") { decode(VECTORS[RSA1], EC256) }
    expect_raises(OIDC::JWS::Error, "needs a P-256 key") { decode(VECTORS[EC256], EC384) }
    expect_raises(OIDC::JWS::Error, "unsupported algorithm") { decode(sign_jwt({"x" => 1}, alg: "HS256"), RSA1) }
  end

  it "refuses EC signatures that are not R and S of the curve's size" do
    token = VECTORS[EC256]
    raw = OIDC::JWS.base64url(token.rpartition('.')[2])
    expect_raises(OIDC::JWS::Error, "signature verification failed") { decode(replace_signature(token, raw[0, 63]), EC256) }
    der = EC256.sign("SHA256", token.rpartition('.')[0])
    expect_raises(OIDC::JWS::Error, "signature verification failed") { decode(replace_signature(token, der), EC256) }
  end

  it "refuses malformed tokens" do
    token = VECTORS[RSA1]
    expect_raises(OIDC::JWS::Error, "2 segments") { decode(token.rpartition('.')[0], RSA1) }
    expect_raises(OIDC::JWS::Error, "4 segments") { decode("#{token}.", RSA1) }
    expect_raises(OIDC::JWS::Error, "base64url") { decode("#{token}==", RSA1) }
    expect_raises(OIDC::JWS::Error, "base64url") { decode(token.tr("_-", "/+"), RSA1) }
    expect_raises(OIDC::JWS::Error, "header is not JSON") { decode("bm9wZQ.e30.", RSA1) }
    expect_raises(OIDC::JWS::Error, "header is not an object") { decode("W10.e30.", RSA1) }
    expect_raises(OIDC::JWS::Error, "no algorithm") { decode("e30.e30.", RSA1) }
  end

  it "accepts an RSA modulus with a leading zero, and refuses EC coordinates of the wrong size" do
    key = public_key(with_member(RSA1.jwk, "n") { |modulus| zero_and(modulus) })
    OIDC::JWS.decode(VECTORS[RSA1]) { key }["iss"].should eq "john"

    expect_raises(OIDC::JWS::Error, "not 32 bytes") { public_key(with_member(EC256.jwk, "x") { |coordinate| zero_and(coordinate) }) }
    expect_raises(OIDC::JWS::Error, "not 32 bytes") { public_key(with_member(EC256.jwk, "y", &.[1..])) }
    expect_raises(OIDC::JWS::Error, "invalid P-256 key") do
      public_key(with_member(EC256.jwk, "y") { |y| y.dup.tap { |bytes| bytes[-1] ^= 1 } }) # off the curve
    end
    p521 = JSON::Any.new(EC256.jwk.as_h.merge({"crv" => JSON::Any.new("P-521")}))
    expect_raises(OIDC::JWS::Error, "unsupported curve") { public_key(p521) }
    expect_raises(OIDC::JWS::Error, "no n") { public_key(JSON.parse(%({"kty": "RSA", "e": "AQAB"}))) }
    expect_raises(OIDC::JWS::Error, "unsupported key type") { public_key(JSON.parse(%({"kty": "OKP", "crv": "Ed25519", "x": "AA"}))) }
  end
end

describe OIDC::JWS::JWKSet do
  it "leaves out keys whose members don't parse" do
    json = {keys: [
      JSON.parse(%({"kid": "no-kty"})),
      JSON.parse(%({"kty": "RSA", "kid": "bad-use", "use": 5})),
      JSON.parse(%("not an object")),
      JSON.parse(%({"kty": "OKP", "kid": "okp", "crv": "Ed25519", "x": "AA"})),
      RSA1.jwk,
    ]}.to_json
    OIDC::JWS::JWKSet.from_json(json).keys.map(&.kid).should eq %w[okp rsa1]
  end

  it "needs keys" do
    expect_raises(JSON::ParseException, "no keys") { OIDC::JWS::JWKSet.from_json(%({})) }
  end
end
