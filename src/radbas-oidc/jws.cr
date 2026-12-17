# :nodoc:
# Compact JWS (RFC 7515) with RS256, RS384, RS512, ES256 and ES384: just enough to verify ID tokens.
module Radbas::OIDC::JWS
  extend self

  # The libcrypto functions for verifying signatures that the standard library doesn't bind. They
  # are declared once all code is loaded, and only if nothing else (such as openssl_ext, whose
  # names these are) has declared them: Crystal refuses a second declaration with other types.
  macro finished
    lib ::LibCrypto
      {% unless ::LibCrypto.has_method?(:d2i_pubkey) %}
        fun d2i_pubkey = d2i_PUBKEY(a : Void**, pp : UInt8**, length : LibC::Long) : Void*
      {% end %}
      {% unless ::LibCrypto.has_method?(:evp_pkey_free) %}
        fun evp_pkey_free = EVP_PKEY_free(pkey : Void*)
      {% end %}
      {% unless ::LibCrypto.has_method?(:evp_digest_verify_init) %}
        fun evp_digest_verify_init = EVP_DigestVerifyInit(
          ctx : EVP_MD_CTX, pctx : Void**, md : EVP_MD, engine : Void*, pkey : Void*,
        ) : LibC::Int
      {% end %}
      {% unless ::LibCrypto.has_method?(:evp_digest_verify_final) %}
        fun evp_digest_verify_final = EVP_DigestVerifyFinal(ctx : EVP_MD_CTX, sig : UInt8*, siglen : LibC::SizeT) : LibC::Int
      {% end %}
      {% unless ::LibCrypto.has_method?(:err_clear_error) %}
        fun err_clear_error = ERR_clear_error
      {% end %}
    end
  end

  # A token, key or signature that can't be verified.
  class Error < Exception
  end

  # The payload of *token*, if its signature verifies with the key the block returns for the
  # header. The block should check the header's `alg`, which picks the algorithm.
  def decode(token : String, & : Hash(String, JSON::Any) -> PublicKey) : JSON::Any
    parts = token.split('.')
    raise Error.new("the token has #{parts.size} segments, expected 3") unless parts.size == 3
    encoded_header, encoded_payload, encoded_signature = parts
    header = parse(encoded_header, "header").as_h? || raise Error.new("the header is not an object")
    alg = header["alg"]?.try(&.as_s?) || raise Error.new("the header names no algorithm")
    key = yield header
    unless key.verify?(alg, "#{encoded_header}.#{encoded_payload}".to_slice, base64url(encoded_signature))
      raise Error.new("signature verification failed")
    end
    parse(encoded_payload, "payload")
  end

  # Decodes unpadded base64url (RFC 7515, section 2), refusing other characters.
  def base64url(text : String) : Bytes
    valid = text.size % 4 != 1 && text.each_char.all? { |char| char.ascii_alphanumeric? || char.in?('-', '_') }
    raise Error.new("invalid base64url") unless valid
    Base64.decode(text)
  end

  private def parse(text : String, part : String) : JSON::Any
    JSON.parse(String.new(base64url(text)))
  rescue ex : JSON::ParseException
    raise Error.new("the #{part} is not JSON: #{ex.message}", cause: ex)
  end

  # A public key for verifying signatures: RSA, or EC on P-256 or P-384.
  class PublicKey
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

  # The bits of DER (ITU-T X.690) needed for public keys and ECDSA signatures.
  private module DER
    extend self

    def sequence(*contents : Bytes) : Bytes
      io = IO::Memory.new
      contents.each { |content| io.write(content) }
      tlv(0x30, io.to_slice)
    end

    # An INTEGER with the unsigned big-endian *value*.
    def integer(value : Bytes) : Bytes
      # minimal: no leading zeros
      value = value[(value.index(&.!=(0)) || value.size)..]
      # a set high bit would make it negative
      value = prepend(0, value) if value.empty? || value[0] >= 0x80
      tlv(0x02, value)
    end

    def bit_string(value : Bytes) : Bytes
      tlv(0x03, prepend(0, value)) # no unused bits
    end

    private def prepend(byte : UInt8, value : Bytes) : Bytes
      result = Bytes.new(value.size + 1, byte)
      value.copy_to(result + 1)
      result
    end

    private def tlv(tag : UInt8, value : Bytes) : Bytes
      io = IO::Memory.new
      io.write_byte(tag)
      if value.size < 0x80
        io.write_byte(value.size.to_u8)
      else
        length = Bytes.new(4)
        IO::ByteFormat::BigEndian.encode(value.size.to_u32, length)
        length = length[length.index!(&.!=(0))..]
        io.write_byte((0x80 | length.size).to_u8)
        io.write(length)
      end
      io.write(value)
      io.to_slice
    end
  end
end
