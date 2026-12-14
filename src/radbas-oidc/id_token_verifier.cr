# :nodoc:
# Verifies the ID tokens of one issuer for one client (OpenID Connect Core 1.0, section 3.1.3.7),
# with the issuer's keys, cached in a `KeySet`.
class Radbas::OIDC::IDTokenVerifier
  # The signature algorithms accepted for ID tokens, if the provider supports them too. `none` and
  # the HMAC algorithms are never accepted: an HMAC key would be the client secret or, with alg
  # confusion, a public key.
  ALGORITHMS = %w[RS256 RS384 RS512 ES256 ES384]

  # Clock skew allowed for `exp`, `iat` and `nbf`.
  LEEWAY = 60.seconds

  @keys = KeySet.new

  def initialize(@issuer : String, @client_id : String)
  end

  # The claims of *id_token*, if it is signed by a key of the issuer with an algorithm of
  # `ALGORITHMS` that the provider offers (*offered*), is about a user for this client, and is
  # valid at *now*. Yields to fetch the key set when needed (see `KeySet#key`).
  def verify(id_token : String, offered : Array(String), now : Time, & : -> Array(JWT::JWKS::JWK)) : Claims
    payload = decode(id_token, offered, now) { yield }
    claims = payload.as_h? || invalid("the claims are not an object")
    check_parties(claims)
    check_times(claims, now)
    Claims.new(payload)
  end

  # Raises unless *claims* carry *nonce*, the one sent in the authorization request.
  def check_nonce(claims : Claims, nonce : String) : Nil
    token_nonce = claims.raw["nonce"]?.try(&.as_s?) || invalid("no nonce")
    invalid("wrong nonce") unless Crypto::Subtle.constant_time_compare(token_nonce, nonce)
  end

  # Raises unless the *refreshed* claims are about the same user for the same client as the
  # *original* ones (OpenID Connect Core 1.0, section 12.2).
  def check_refreshed(refreshed : Claims, original : Claims) : Nil
    after, before = refreshed.raw, original.raw
    invalid("not the subject of the login") unless after["sub"]? == before["sub"]?
    invalid("not the audience of the login") unless audiences(after["aud"]?).to_set == audiences(before["aud"]?).to_set
    invalid("not the authorized party of the login") unless after["azp"]? == before["azp"]?
  end

  # The payload of *id_token*, if it is signed by a key of the provider with an accepted
  # algorithm.
  private def decode(id_token : String, offered : Array(String), now : Time, & : -> Array(JWT::JWKS::JWK)) : JSON::Any
    payload, _ = JWT.decode(id_token, verify: true, validate: false) do |header|
      alg = header["alg"]?.try(&.as_s?)
      unless alg && ALGORITHMS.includes?(alg) && offered.includes?(alg)
        invalid("algorithm #{alg.inspect} is not accepted")
      end
      # RFC 7515, section 4.1.11: no extension is understood here
      invalid("critical header parameters are not supported") if header.has_key?("crit")
      @keys.key(header["kid"]?.try(&.as_s?), alg, now) { yield }.to_pem
    end
    payload
  rescue ex : JWT::Error | OpenSSL::Error | Base64::Error | JSON::ParseException | TypeCastError
    raise VerificationError.new("ID token: #{ex.message}", cause: ex)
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
end
