# :nodoc:
# The provider's signing keys (its JWK set), cached. The key set is fetched on first use, again
# once it is older than `MAX_AGE`, so a withdrawn key isn't trusted for long, and again when a
# token names an unknown key (key rotation), at most once per `REFRESH`.
class Radbas::OIDC::KeySet
  REFRESH = 10.seconds
  MAX_AGE = 1.hour

  private CURVES = {"ES256" => "P-256", "ES384" => "P-384"}

  @keys = [] of JWT::JWKS::JWK
  @fetched_at : Time?
  @mutex = Mutex.new

  # The key for *kid* and *alg*. Yields to fetch the key set when needed. Raises
  # `VerificationError` if no key fits.
  def key(kid : String?, alg : String, now : Time, & : -> Array(JWT::JWKS::JWK)) : JWT::JWKS::JWK
    @mutex.synchronize do
      age = @fetched_at.try { |fetched_at| now - fetched_at }
      if age.nil? || age >= MAX_AGE || (age >= REFRESH && find(kid, alg).nil?)
        @keys = yield
        @fetched_at = now
      end
      find(kid, alg) || raise VerificationError.new("ID token: no key #{kid.inspect} for #{alg} in the key set")
    end
  end

  # The signing key with *kid* whose type fits *alg*. Without *kid*, the only key that fits
  # (OpenID Connect Core 1.0, section 10.1).
  private def find(kid : String?, alg : String) : JWT::JWKS::JWK?
    candidates = @keys.select { |jwk| fits?(jwk, alg) }
    return candidates.find(&.kid.==(kid)) if kid
    candidates.first if candidates.size == 1
  end

  private def fits?(jwk : JWT::JWKS::JWK, alg : String) : Bool
    return false if jwk.alg.try(&.!=(alg)) || jwk.use.try(&.!=("sig"))
    return false if jwk.key_ops.try { |ops| !ops.includes?("verify") }
    if alg.starts_with?("RS")
      jwk.kty == "RSA"
    else
      jwk.kty == "EC" && jwk.crv == CURVES[alg]?
    end
  end
end
