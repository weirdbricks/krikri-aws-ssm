require "../errors"

# The smux frame layer AWS Session Manager port forwarding runs over the data
# channel, pinned to protocol version 1.
#
# Provenance: `xtaci/smux` (MIT) as vendored by `aws/session-manager-plugin`
# (`vendor/src/github.com/xtaci/smux`) and by `aws/amazon-ssm-agent` 3.3.x
# (`vendor/github.com/xtaci/smux` v1.5.15). Both AWS implementations construct
# `smux.DefaultConfig()`, whose `Version` is 1. The layout, command numbers and
# default limits below are read from that source; the code is this shard's own
# (see `NOTICE` and `docs/port-forwarding.md`).
module KrikriAwsSsm::Smux
  # Wire constants of the version-1 frame layer.
  module Protocol
    # The only version this shard speaks: `smux.DefaultConfig().Version`.
    VERSION           = 1_u8
    SIZE_OF_VERSION   =    1
    SIZE_OF_COMMAND   =    1
    SIZE_OF_LENGTH    =    2
    SIZE_OF_STREAM_ID =    4
    # version, command, length, stream id - in that order.
    HEADER_SIZE = SIZE_OF_VERSION + SIZE_OF_COMMAND + SIZE_OF_LENGTH + SIZE_OF_STREAM_ID
    # `MaxFrameSize` in `smux.DefaultConfig()`: payload bytes per frame. The
    # header's length field is 16-bit, so 65535 is the hard ceiling.
    MAX_FRAME_SIZE = 32_768
    # `MaxReceiveBuffer` in `smux.DefaultConfig()`: version 1's flow control is
    # one session-wide receive budget shared by every stream.
    RECEIVE_BUFFER = 4 * 1024 * 1024
    # `KeepAliveInterval` / `KeepAliveTimeout` in `smux.DefaultConfig()`.
    KEEPALIVE_INTERVAL = 10.seconds
    KEEPALIVE_TIMEOUT  = 30.seconds
    # `defaultAcceptBacklog`: how many peer-opened streams may exist at once.
    MAX_STREAMS = 1024
    # `newSession` seeds the id counter at 1 for a client and 0 for a server,
    # and `OpenStream` adds 2 before using it: a client's first stream is 3 and
    # a server's first is 2. Both sides reserve every other id, so a peer SYN
    # whose id has our own parity is a collision, not a new stream.
    CLIENT_STREAM_ID_SEED = 1_u32
    SERVER_STREAM_ID_SEED = 0_u32
  end

  # Frame commands. Version 1 defines exactly these four; version 2 adds
  # `cmdUPD` (4), which this shard rejects instead of misreading its payload.
  enum Command : UInt8
    # Open a stream.
    Syn = 0
    # The sender will write no more on this stream (its EOF mark).
    Fin = 1
    # Stream payload.
    Psh = 2
    # Keepalive.
    Nop = 3

    # Only `Psh` carries a payload.
    def payload_allowed? : Bool
      psh?
    end
  end

  # One multiplexed frame: an 8-byte header and its payload.
  #
  # The header is `version(1) command(1) length(2, little-endian)
  # stream-id(4, little-endian)`. `length` counts payload bytes only.
  struct Frame
    getter command : Command
    getter stream_id : UInt32
    getter payload : Bytes

    def initialize(@command : Command, @stream_id : UInt32, @payload : Bytes = Bytes.empty)
    end

    def version : UInt8
      Protocol::VERSION
    end

    def length : Int32
      @payload.size
    end

    # Serializes the frame. Raises `ProtocolError` for a frame that could not
    # be parsed back: a payload on a control frame, or a payload the 16-bit
    # length field cannot express.
    def encode : Bytes
      unless @command.payload_allowed? || @payload.empty?
        raise ProtocolError.new("smux #{@command} frame must not carry a #{@payload.size}-byte payload")
      end
      if @payload.size > UInt16::MAX
        raise ProtocolError.new("smux payload of #{@payload.size} bytes does not fit the 16-bit length field")
      end
      bytes = Bytes.new(Protocol::HEADER_SIZE + @payload.size)
      bytes[0] = Protocol::VERSION
      bytes[1] = @command.value
      IO::ByteFormat::LittleEndian.encode(@payload.size.to_u16, bytes[2, 2])
      IO::ByteFormat::LittleEndian.encode(@stream_id, bytes[4, 4])
      @payload.copy_to(bytes[Protocol::HEADER_SIZE, @payload.size]) unless @payload.empty?
      bytes
    end

    def to_s(io : IO) : Nil
      io << "Frame(v" << version << ", " << @command << ", stream=" << @stream_id
      io << ", length=" << @payload.size << ')'
    end
  end

  # Reassembles frames from a transport's byte stream.
  #
  # Every length that decides a buffer offset or an allocation comes from the
  # peer, so each one is bounded before it is used: the command must be one of
  # the four version-1 commands, a control frame must be empty, a stream id
  # must be non-zero (and zero on a NOP), and a payload must fit
  # `max_frame_size`. An oversized header is refused before its payload is
  # read, so a peer cannot make this side wait for bytes it will never send.
  class Reader
    getter max_frame_size : Int32

    def initialize(@transport : Transport, @max_frame_size : Int32 = Protocol::MAX_FRAME_SIZE)
      unless @max_frame_size > 0 && @max_frame_size <= UInt16::MAX
        raise ConfigurationError.new("max_frame_size must be between 1 and #{UInt16::MAX}")
      end
      # Exactly one maximum-size frame fits, so a frame is either complete or
      # refused; the reader never grows its buffer on a peer's say-so.
      @buffer = Bytes.new(Protocol::HEADER_SIZE + @max_frame_size)
      @size = 0
      @offset = 0
    end

    # The next frame, blocking until one arrives. Returns nil at a clean end of
    # stream (the transport ended on a frame boundary) and raises
    # `ProtocolError` for anything a broken or hostile peer can send.
    def next_frame : Frame?
      available = fill(Protocol::HEADER_SIZE)
      if available < Protocol::HEADER_SIZE
        return if available.zero?
        raise ProtocolError.new(
          "smux stream ended inside a header (#{available} of #{Protocol::HEADER_SIZE} bytes)")
      end

      version = @buffer[0]
      unless version == Protocol::VERSION
        raise ProtocolError.new("smux frame version #{version}, expected #{Protocol::VERSION}")
      end
      command = Command.from_value?(@buffer[1]) ||
                raise ProtocolError.new(
                  "unknown smux command #{@buffer[1]} for protocol version #{Protocol::VERSION}")
      length = IO::ByteFormat::LittleEndian.decode(UInt16, @buffer[2, 2]).to_i32
      stream_id = IO::ByteFormat::LittleEndian.decode(UInt32, @buffer[4, 4])
      check_header(command, stream_id, length)

      frame_size = Protocol::HEADER_SIZE + length
      if fill(frame_size) < frame_size
        raise ProtocolError.new(
          "smux stream ended inside a #{length}-byte #{command} frame")
      end
      payload = @buffer[Protocol::HEADER_SIZE, length].dup
      @offset = frame_size
      Frame.new(command, stream_id, payload)
    end

    # Bounds-checks a header before its payload is read.
    private def check_header(command : Command, stream_id : UInt32, length : Int32) : Nil
      case command
      when .nop?
        unless length.zero?
          raise ProtocolError.new("smux NOP frame with a #{length}-byte payload")
        end
        unless stream_id.zero?
          raise ProtocolError.new("smux NOP frame on stream #{stream_id}, expected 0")
        end
      when .syn?, .fin?
        # A payload never belongs on a control frame. The reference receive
        # loop would leave those bytes in the stream and misread the next
        # header as a frame.
        unless length.zero?
          raise ProtocolError.new("smux #{command} frame with a #{length}-byte payload")
        end
        check_stream_id(command, stream_id)
      when .psh?
        check_stream_id(command, stream_id)
        if length > @max_frame_size
          raise ProtocolError.new(
            "smux PSH frame of #{length} bytes exceeds the #{@max_frame_size}-byte maximum")
        end
      end
    end

    private def check_stream_id(command : Command, stream_id : UInt32) : Nil
      return unless stream_id.zero?
      raise ProtocolError.new("smux #{command} frame on stream 0")
    end

    # Makes at least `need` bytes available and returns how many are buffered
    # (fewer only at end of stream).
    private def fill(need : Int32) : Int32
      if @offset > 0
        @size -= @offset
        # `move_from`, not `copy_from`: the source and destination overlap.
        @buffer.to_unsafe.move_from(@buffer.to_unsafe + @offset, @size) if @size > 0
        @offset = 0
      end
      while @size < need
        count = @transport.read(@buffer[@size, @buffer.size - @size])
        break if count <= 0
        @size += count
      end
      @size
    end
  end

  # Raised when this side has used every stream id it may allocate (the
  # reference's `ErrGoAway`): a session can multiplex about 2^31 streams.
  class StreamIdExhausted < Error
  end
end
