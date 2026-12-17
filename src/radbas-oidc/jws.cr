# :nodoc:
# Compact JWS (RFC 7515) with RS256, RS384, RS512, ES256 and ES384: just enough to verify ID tokens.
module Radbas::OIDC::JWS
  extend self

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
end

require "./jws/*"
