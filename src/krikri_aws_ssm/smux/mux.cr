require "../errors"
require "./frame"
require "./stream"
require "./transport"

module KrikriAwsSsm::Smux
  # Which side of a mux this is.
  #
  # AWS's plugin is the client (it opens a stream per forwarded connection) and
  # the SSM agent is the server (it accepts a stream and dials the destination);
  # see `muxportforwarding.go` and `port_mux.go`.
  enum Role
    Client
    Server
  end

  # Tunables for a `Mux`. The defaults are `smux.DefaultConfig()` - what both
  # AWS implementations construct - except `keepalive_interval`, which is nil
  # here because AWS turns smux keepalive off for current agents: a NOP is
  # data-channel traffic and defeats the Session Manager idle timeout.
  struct Config
    property max_frame_size : Int32
    property receive_buffer : Int64
    property max_streams : Int32
    # nil disables keepalive entirely.
    property keepalive_interval : Time::Span?
    property keepalive_timeout : Time::Span

    def initialize(@max_frame_size : Int32 = Protocol::MAX_FRAME_SIZE,
                   @receive_buffer : Int64 = Protocol::RECEIVE_BUFFER.to_i64,
                   @max_streams : Int32 = Protocol::MAX_STREAMS,
                   @keepalive_interval : Time::Span? = nil,
                   @keepalive_timeout : Time::Span = Protocol::KEEPALIVE_TIMEOUT)
      unless @max_frame_size > 0 && @max_frame_size <= UInt16::MAX
        raise ConfigurationError.new("max_frame_size must be between 1 and #{UInt16::MAX}")
      end
      unless @receive_buffer > 0
        raise ConfigurationError.new("receive_buffer must be positive")
      end
      unless @max_streams > 0
        raise ConfigurationError.new("max_streams must be positive")
      end
      if interval = @keepalive_interval
        unless interval > Time::Span.zero
          raise ConfigurationError.new("keepalive_interval must be positive")
        end
        unless @keepalive_timeout > interval
          raise ConfigurationError.new("keepalive_timeout must be longer than keepalive_interval")
        end
      end
    end
  end

  # A multiplexer over one byte pipe: the smux session.
  #
  # One reader fiber decodes frames and dispatches them; writes are serialized
  # on the transport. Flow control is version 1's: a single session-wide
  # receive budget, charged as peer payload is buffered and returned as the
  # caller reads it, so the reader stops pulling from the transport while a
  # consumer is behind.
  class Mux
    # Longest a blocked waiter sleeps before re-checking its condition.
    WAIT_CAP = 100.milliseconds

    getter role : Role
    getter config : Config

    def initialize(@transport : Transport, @role : Role = Role::Client,
                   @config : Config = Config.new)
      @reader = Reader.new(@transport, @config.max_frame_size)
      @streams = {} of UInt32 => Stream
      @streams_mutex = Mutex.new
      @accepts = Deque(Stream).new
      @accepts_mutex = Mutex.new
      @accept_signal = Channel(Nil).new(1)
      # The reference seeds the counter per role and adds 2 before using it.
      @next_stream_id = @role.client? ? Protocol::CLIENT_STREAM_ID_SEED : Protocol::SERVER_STREAM_ID_SEED
      @stream_id_mutex = Mutex.new
      @receive_budget = @config.receive_buffer
      @budget_signal = Channel(Nil).new(1)
      @write_mutex = Mutex.new
      @state_mutex = Mutex.new
      @closed = false
      @error = nil.as(Exception?)
      @connect_errors = 0
      @last_read_at = Time.instant
      spawn { read_loop }
      spawn { keepalive_loop } if @config.keepalive_interval
    end

    def max_frame_size : Int32
      @config.max_frame_size
    end

    def closed? : Bool
      @state_mutex.synchronize { @closed }
    end

    # The protocol or transport failure that closed this mux, if any. A clean
    # end of the transport leaves it nil.
    def error : Exception?
      @state_mutex.synchronize { @error }
    end

    # Streams currently registered in either direction.
    def streams_open : Int32
      @streams_mutex.synchronize { @streams.size }
    end

    # How many agent-reported failed dials were attributed to a stream.
    def connect_errors : Int32
      @state_mutex.synchronize { @connect_errors }
    end

    # Opens a stream and sends SYN. The peer accepts it with
    # `accept_stream`; nothing is sent on it until this side writes.
    def open_stream : Stream
      raise IO::Error.new("smux session is closed") if closed?
      id = allocate_stream_id
      stream = Stream.new(id, self, opened_by_us: true)
      # Register before the SYN is on the wire: a peer may answer (or FIN)
      # before `send_frame` returns.
      @streams_mutex.synchronize { @streams[id] = stream }
      begin
        send_frame(Command::Syn, id, Bytes.empty)
      rescue ex : IO::Error
        @streams_mutex.synchronize { @streams.delete(id) }
        raise ex
      end
      stream
    end

    # The next stream the peer opened, or nil once the mux is closed or
    # `timeout` elapses (nil blocks until one of those happens).
    def accept_stream(timeout : Time::Span? = nil) : Stream?
      deadline = timeout.try { |span| Time.instant + span }
      loop do
        return if closed?
        stream = @accepts_mutex.synchronize { @accepts.shift? }
        return stream if stream
        wait = WAIT_CAP
        if deadline
          remaining = deadline - Time.instant
          return if remaining <= Time::Span.zero
          wait = remaining if remaining < wait
        end
        select
        when @accept_signal.receive?
        when timeout(wait)
        end
      end
    end

    # Writes one frame. Serialized here so frames from different streams never
    # interleave on the transport.
    def send_frame(command : Command, stream_id : UInt32, payload : Bytes) : Nil
      raise IO::Error.new("smux session is closed") if closed?
      @write_mutex.synchronize do
        raise IO::Error.new("smux session is closed") if closed?
        @transport.write(Frame.new(command, stream_id, payload).encode)
      end
    rescue ex : Error
      # A shard error from the transport (the SSM data channel reports a
      # closed channel that way): close and surface it as an IO failure.
      close!(ex)
      raise IO::Error.new("smux session closed: #{ex.message}", cause: ex)
    rescue ex : IO::Error
      close!(ex)
      raise ex
    end

    # Puts consumed receive-budget bytes back, waking the reader if it was
    # waiting for room.
    def return_tokens(count : Int64) : Nil
      return if count <= 0
      woke = @state_mutex.synchronize do
        next false if @receive_budget > 0
        # Capped: a stream can return at most what it was charged.
        @receive_budget = Math.min(@receive_budget + count, @config.receive_buffer)
        true
      end
      signal_budget if woke
    end

    # Records an agent-reported failed dial and marks the stream it belongs to.
    #
    # The agent's `ConnectToPortError` flag payload carries no stream id and is
    # written immediately before it closes the stream it could not dial
    # (`port_mux.go`), so the attribution is the oldest stream this side opened
    # that the peer has not sent a byte for. Returns the marked stream, or nil
    # when nothing was open to mark.
    def mark_connect_error : Stream?
      candidate = @streams_mutex.synchronize do
        @streams.values
          .select { |stream| stream.opened_by_us? && !stream.refused? && stream.received_bytes.zero? }
          .min_by?(&.id)
      end
      @state_mutex.synchronize { @connect_errors += 1 }
      candidate.try(&.refuse!)
      candidate
    end

    # Sends FIN for a stream this side closed and forgets it, returning the
    # receive budget its unread payload held.
    def close_stream(stream : Stream) : Nil
      removed = @streams_mutex.synchronize { @streams.delete(stream.id) }
      return unless removed
      return_tokens(stream.take_buffered)
      return if closed?
      begin
        send_frame(Command::Fin, stream.id, Bytes.empty)
      rescue IO::Error
        # FIN is best effort: `send_frame` already closed the mux, and the
        # stream is gone either way.
      end
    end

    # Closes every stream and the transport. Idempotent.
    def close : Nil
      close!(nil)
    end

    # --- reader -----------------------------------------------------------

    private def read_loop : Nil
      loop do
        return unless await_budget
        frame = @reader.next_frame
        if frame.nil?
          # The peer ended the pipe on a frame boundary: a clean end of the
          # multiplexed session, not a protocol failure.
          close!(nil)
          return
        end
        @state_mutex.synchronize { @last_read_at = Time.instant }
        dispatch(frame)
      end
    rescue ex : Error
      # ProtocolError, or a transport that raised a shard error.
      close!(ex)
    rescue ex : IO::Error
      close!(ex)
    end

    private def dispatch(frame : Frame) : Nil
      case frame.command
      when .syn?
        accept_peer_stream(frame.stream_id)
      when .fin?
        stream(frame.stream_id).try(&.peer_fin!)
      when .psh?
        receive_payload(frame)
      else
        # A NOP carries nothing; `read_loop` already recorded the activity it
        # proves.
      end
    end

    private def accept_peer_stream(id : UInt32) : Nil
      if own_stream_id?(id)
        # A peer SYN on an id this side allocates would collide with a stream
        # opened later; the reference only ignores the duplicate, which loses
        # the collision silently.
        raise ProtocolError.new(
          "smux SYN on stream #{id}, an id the #{@role} role allocates")
      end
      stream = @streams_mutex.synchronize do
        next if @streams.has_key?(id)
        if @streams.size >= @config.max_streams
          raise ProtocolError.new(
            "smux peer opened more than #{@config.max_streams} streams")
        end
        accepted = Stream.new(id, self, opened_by_us: false)
        @streams[id] = accepted
        accepted
      end
      return unless stream
      @accepts_mutex.synchronize { @accepts << stream }
      signal_accept
    end

    private def receive_payload(frame : Frame) : Nil
      stream = stream(frame.stream_id)
      # Payload for a stream that is gone (or was never opened) is discarded,
      # as the reference receive loop does, and holds no receive budget.
      return unless stream
      return unless stream.receive_data(frame.payload)
      @state_mutex.synchronize { @receive_budget -= frame.payload.size }
    end

    private def stream(id : UInt32) : Stream?
      @streams_mutex.synchronize { @streams[id]? }
    end

    private def own_stream_id?(id : UInt32) : Bool
      @role.client? ? id.odd? : id.even?
    end

    private def allocate_stream_id : UInt32
      @stream_id_mutex.synchronize do
        if @next_stream_id > UInt32::MAX - 2
          raise StreamIdExhausted.new(
            "smux stream ids are exhausted; start a new session")
        end
        @next_stream_id += 2
        @next_stream_id
      end
    end

    private def await_budget : Bool
      loop do
        return false if closed?
        return true if @state_mutex.synchronize { @receive_budget > 0 }
        select
        when @budget_signal.receive?
        when timeout(WAIT_CAP)
        end
      end
    end

    private def keepalive_loop : Nil
      interval = @config.keepalive_interval
      return unless interval
      loop do
        sleep interval
        return if closed?
        last_read = @state_mutex.synchronize { @last_read_at }
        if Time.instant - last_read > @config.keepalive_timeout
          close!(Error.new(
            "smux keepalive timed out after #{@config.keepalive_timeout}"))
          return
        end
        send_frame(Command::Nop, 0_u32, Bytes.empty)
      end
    rescue IO::Error
      # A failed NOP means the transport is gone; `send_frame` closed the mux.
    end

    # --- lifecycle --------------------------------------------------------

    private def close!(error : Exception?) : Nil
      first = @state_mutex.synchronize do
        next false if @closed
        @closed = true
        @error ||= error
        true
      end
      return unless first
      signal_budget
      signal_accept
      streams = @streams_mutex.synchronize do
        open = @streams.values
        @streams.clear
        open
      end
      @accepts_mutex.synchronize { @accepts.clear }
      streams.each(&.shutdown)
      @transport.close
    end

    private def signal_budget : Nil
      select
      when @budget_signal.send(nil)
      else
      end
    end

    private def signal_accept : Nil
      select
      when @accept_signal.send(nil)
      else
      end
    end
  end
end
