# :nodoc:
# A public key for verifying signatures: RSA, or EC on P-256 or P-384.
class Radbas::OIDC::JWS::PublicKey
  # Curve name => key coordinate size, curve OID in DER.
  private CURVES = {
    "P-256" => {32, Bytes[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]},
    "P-384" => {48, Bytes[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]},
  }
  private RSA_ENCRYPTION  = Bytes[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]
  private ID_EC_PUBLICKEY = Bytes[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]
  private DER_NULL        = Bytes[0x05, 0x00]

  # `RSA`, `P-256` or `P-384`.
  getter type : String

  # An RSA key with modulus *n* and exponent *e*, unsigned big-endian.
  def self.rsa(n : Bytes, e : Bytes) : PublicKey
    raise Error.new("empty RSA modulus or exponent") if n.empty? || e.empty?
    rsa_key = DER.sequence(DER.integer(n), DER.integer(e))
    new("RSA", DER.sequence(DER.sequence(RSA_ENCRYPTION, DER_NULL), DER.bit_string(rsa_key)))
  end

  # An EC key on *curve* (`P-256` or `P-384`) at the point *x*, *y*.
  def self.ec(curve : String, x : Bytes, y : Bytes) : PublicKey
    size, oid = CURVES[curve]? || raise Error.new("unsupported curve #{curve.inspect}")
    # RFC 7518, section 6.2.1.2: the coordinates have the full size of the curve
    raise Error.new("EC coordinates are not #{size} bytes") unless x.size == size && y.size == size
    point = Bytes.new(1 + 2 * size, 0x04_u8)
    x.copy_to(point + 1)
    y.copy_to(point + 1 + size)
    new(curve, DER.sequence(DER.sequence(ID_EC_PUBLICKEY, oid), DER.bit_string(point)))
  end

  # A key from its DER-encoded SubjectPublicKeyInfo.
  private def initialize(@type : String, der : Bytes)
    pointer = der.to_unsafe
    @pkey = LibCrypto.d2i_pubkey(nil, pointerof(pointer), der.size)
    if @pkey.null?
      LibCrypto.err_clear_error
      raise Error.new("invalid #{type} key")
    end
  end

  def finalize
    LibCrypto.evp_pkey_free(@pkey)
  end

  # Whether *signature* is this key's signature of *data* with *alg*.
  def verify?(alg : String, data : Bytes, signature : Bytes) : Bool
    digest =
      case alg
      when "RS256", "ES256" then "SHA256"
      when "RS384", "ES384" then "SHA384"
      when "RS512"          then "SHA512"
      else                       raise Error.new("unsupported algorithm #{alg.inspect}")
      end
    if alg.starts_with?("ES")
      curve = alg == "ES256" ? "P-256" : "P-384"
      raise Error.new("#{alg} needs a #{curve} key, not #{type}") unless type == curve
      # RFC 7518, section 3.4: R and S, each the size of the curve, not DER
      size = CURVES[curve][0]
      return false unless signature.size == 2 * size
      signature = DER.sequence(DER.integer(signature[0, size]), DER.integer(signature[size, size]))
    else
      raise Error.new("#{alg} needs an RSA key, not #{type}") unless type == "RSA"
    end
    verify_digest?(digest, data, signature)
  end

  private def verify_digest?(digest : String, data : Bytes, signature : Bytes) : Bool
    md = LibCrypto.evp_get_digestbyname(digest)
    raise Error.new("no #{digest} in libcrypto") if md.null?
    ctx = LibCrypto.evp_md_ctx_new
    raise Error.new("out of memory") if ctx.null?
    begin
      LibCrypto.evp_digest_verify_init(ctx, nil, md, nil, @pkey) == 1 &&
        LibCrypto.evp_digestupdate(ctx, data, data.size) == 1 &&
        LibCrypto.evp_digest_verify_final(ctx, signature, signature.size) == 1
    ensure
      LibCrypto.evp_md_ctx_free(ctx)
      # a failed verification leaves errors, which would show up in later, unrelated calls
      LibCrypto.err_clear_error
    end
  end
end
