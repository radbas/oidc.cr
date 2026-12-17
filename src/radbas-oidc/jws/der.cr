module Radbas::OIDC::JWS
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
