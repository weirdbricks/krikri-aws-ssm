require "digest/sha256"
require "uuid"
require "./errors"
require "./payload"
require "./uuid"

module KrikriAwsSsm
  # A Session Manager data-channel frame: a 120-byte header followed by the
  # payload. Field layout and offsets are pinned from
  # `aws/session-manager-plugin` `src/message/clientmessage.go` and
  # `src/message/messageparser.go`.
  #
  # All integers are big-endian. `MessageType` is ASCII, padded with spaces to
  # 32 bytes. `MessageId` uses Java `UUID` byte order (see `UUIDCodec`). The
  # payload digest is SHA-256 of the payload exactly as sent.
  class Message
    # Header length stored in the first field: everything after that field.
    HEADER_LENGTH = 116
    # Bytes before the payload.
    TOTAL_HEADER_LENGTH = 120
    MESSAGE_TYPE_LENGTH =  32

    getter header_length : UInt32
    getter message_type : String
    getter schema_version : UInt32
    getter created_date : UInt64
    getter sequence_number : Int64
    getter flags : UInt64
    getter message_id : UUID
    getter payload_type : UInt32
    getter payload : Bytes

    def initialize(@message_type : String, @payload : Bytes = Bytes.empty,
                   @payload_type : UInt32 = PayloadType::Undefined.value,
                   @sequence_number : Int64 = 0_i64,
                   @flags : UInt64 = Flags::NONE,
                   @message_id : UUID = UUID.random,
                   @created_date : UInt64 = Time.utc.to_unix_ms.to_u64,
                   @schema_version : UInt32 = 1_u32)
      @header_length = HEADER_LENGTH.to_u32
    end

    private def initialize(@header_length : UInt32, @message_type : String,
                           @schema_version : UInt32, @created_date : UInt64,
                           @sequence_number : Int64, @flags : UInt64,
                           @message_id : UUID, @payload_type : UInt32,
                           @payload : Bytes)
    end

    # Always computed from the current payload, so it cannot go stale if a
    # caller mutates the buffer after construction.
    def payload_digest : Bytes
      Digest::SHA256.digest(@payload)
    end

    def syn? : Bool
      @flags & Flags::SYN != 0
    end

    def fin? : Bool
      @flags & Flags::FIN != 0
    end

    def acknowledge? : Bool
      @message_type == MessageType::ACKNOWLEDGE
    end

    def payload_length : UInt32
      @payload.size.to_u32
    end

    # Encode this message. The digest is always computed over the payload,
    # matching `ClientMessage.SerializeClientMessage`.
    def encode : Bytes
      bytes = Bytes.new(TOTAL_HEADER_LENGTH + @payload.size)
      write_u32(bytes, 0, @header_length)
      write_message_type(bytes)
      write_u32(bytes, 36, @schema_version)
      write_u64(bytes, 40, @created_date)
      write_u64(bytes, 48, @sequence_number.to_u64!)
      write_u64(bytes, 56, @flags)
      UUIDCodec.encode_to(@message_id, bytes[64, 16])
      write_digest(bytes[80, 32])
      write_u32(bytes, 112, @payload_type)
      write_u32(bytes, 116, @payload.size.to_u32)
      @payload.copy_to(bytes[TOTAL_HEADER_LENGTH, @payload.size]) unless @payload.empty?
      bytes
    end

    # The acknowledgement body for a received frame, byte-identical to
    # `AcknowledgeContent#to_json` without the JSON::Builder and the
    # intermediate id string.
    def self.acknowledge_payload(message_type : String, message_id : UUID, sequence_number : Int64) : Bytes
      json = String.build(192) do |io|
        io << %({"AcknowledgedMessageType":)
        message_type.to_json(io)
        io << %(,"AcknowledgedMessageId":")
        message_id.to_s(io)
        io << %(","AcknowledgedMessageSequenceNumber":)
        sequence_number.to_s(io)
        io << %(,"IsSequentialMessage":true})
      end
      json.to_slice
    end

    # Decode one frame and verify its payload digest. Raises `ProtocolError`
    # for malformed input and `DigestMismatch` when the digest does not match.
    def self.decode(bytes : Bytes) : Message
      decode(bytes, owned: false)
    end

    # Like `decode`, but takes ownership of `bytes`: the payload is a slice of
    # the passed buffer instead of a copy. The caller must not reuse or mutate
    # `bytes` afterwards. The payload keeps the whole frame alive.
    def self.decode_owned(bytes : Bytes) : Message
      decode(bytes, owned: true)
    end

    private def self.decode(bytes : Bytes, owned : Bool) : Message
      raise ProtocolError.new("message shorter than its #{TOTAL_HEADER_LENGTH}-byte header") if bytes.size < TOTAL_HEADER_LENGTH

      header_length = read_u32(bytes, 0)
      raise ProtocolError.new("unexpected header length #{header_length}, expected #{HEADER_LENGTH}") unless header_length == HEADER_LENGTH

      # The type is ASCII by construction; no UTF-8 validation is done on a
      # hostile field, matching the reference (dispatch is an exact match).
      message_type = parse_message_type(bytes[4, MESSAGE_TYPE_LENGTH])
      raise ProtocolError.new("message type is empty") if message_type.empty?

      schema_version = read_u32(bytes, 36)
      created_date = read_u64(bytes, 40)
      sequence_number = read_u64(bytes, 48).to_i64!
      flags = read_u64(bytes, 56)
      message_id = read_uuid(bytes, 64)
      payload_digest = bytes[80, 32]
      payload_type = read_u32(bytes, 112)
      payload_length = read_u32(bytes, 116)

      # Widen before adding: `Int32 + UInt32` promotes to `Int32`, so a
      # hostile `PayloadLength` above 2^31 raises `OverflowError` here instead
      # of the typed `ProtocolError` this method promises.
      unless bytes.size.to_i64 == TOTAL_HEADER_LENGTH.to_i64 + payload_length.to_i64
        raise ProtocolError.new(
          "payload length #{payload_length} does not match frame size #{bytes.size - TOTAL_HEADER_LENGTH}")
      end

      payload = bytes[TOTAL_HEADER_LENGTH, payload_length]
      payload = payload.dup unless owned || payload.empty?

      verify_digest!(message_type, payload, payload_digest)
      new(header_length, message_type, schema_version, created_date, sequence_number,
        flags, message_id, payload_type, payload)
    end

    # Matches `ClientMessage.Validate`: zero-length payloads and
    # start/pause_publication are not digest-checked.
    private def self.verify_digest!(message_type : String, payload : Bytes, digest : Bytes) : Nil
      return if payload.empty?
      return if MessageType.digest_exempt?(message_type)
      actual = Digest::SHA256.digest(payload)
      return if actual == digest
      raise DigestMismatch.new(message_type, digest, actual)
    end

    # Same SHA-256 as `payload_digest`, written straight into the header.
    private def write_digest(dst : Bytes) : Nil
      Digest::SHA256.new.tap(&.update(@payload)).final(dst)
    end

    private def write_message_type(bytes : Bytes) : Nil
      if @message_type.bytesize > MESSAGE_TYPE_LENGTH
        raise ProtocolError.new("message type #{@message_type.inspect} exceeds #{MESSAGE_TYPE_LENGTH} bytes")
      end
      # Decode strips and maps NUL to a space, so such a type would not
      # round-trip; reject it here instead of writing a frame that changes.
      if @message_type.includes?('\0') || @message_type != @message_type.strip
        raise ProtocolError.new("message type #{@message_type.inspect} must not contain NUL or edge whitespace")
      end
      bytes[4, MESSAGE_TYPE_LENGTH].fill(' '.ord.to_u8)
      @message_type.to_slice.copy_to(bytes[4, @message_type.bytesize])
    end

    private def write_u32(bytes : Bytes, offset : Int32, value : UInt32) : Nil
      IO::ByteFormat::BigEndian.encode(value, bytes[offset, 4])
    end

    private def write_u64(bytes : Bytes, offset : Int32, value : UInt64) : Nil
      IO::ByteFormat::BigEndian.encode(value, bytes[offset, 8])
    end

    # Known types resolve to their constant without allocating; anything else
    # takes the general path (NUL mapped to a space, then stripped).
    private def self.parse_message_type(field : Bytes) : String
      last = field.size
      while last > 0 && (field[last - 1] == 0_u8 || field[last - 1] == 32_u8)
        last -= 1
      end
      trimmed = field[0, last]
      {% for name in %w[OUTPUT_STREAM_DATA ACKNOWLEDGE CHANNEL_CLOSED INPUT_STREAM_DATA START_PUBLICATION PAUSE_PUBLICATION] %}
        return MessageType::{{ name.id }} if trimmed == MessageType::{{ name.id }}.to_slice
      {% end %}
      String.new(field).tr("\0", " ").strip
    end

    # `UUIDCodec.decode` without the intermediate heap buffer.
    private def self.read_uuid(bytes : Bytes, offset : Int32) : UUID
      rfc = uninitialized StaticArray(UInt8, 16)
      rfc.to_slice[0, 8].copy_from(bytes[offset + 8, 8])
      rfc.to_slice[8, 8].copy_from(bytes[offset, 8])
      UUID.new(rfc)
    end

    private def self.read_u32(bytes : Bytes, offset : Int32) : UInt32
      IO::ByteFormat::BigEndian.decode(UInt32, bytes[offset, 4])
    end

    private def self.read_u64(bytes : Bytes, offset : Int32) : UInt64
      IO::ByteFormat::BigEndian.decode(UInt64, bytes[offset, 8])
    end
  end
end
