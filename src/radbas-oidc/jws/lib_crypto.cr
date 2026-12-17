module Radbas::OIDC::JWS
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
end
