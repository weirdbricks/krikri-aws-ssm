require "../errors"
require "./frame"

module KrikriAwsSsm::Smux
  # One multiplexed stream: a bidirectional byte stream over a `Mux`.
  #
  # It is an `IO`, so a caller forwards a connection by copying each direction
  # between it and a stream (`IO.copy`). `read` returns 0 once the peer sent
  # FIN, `write` splits into `max_frame_size` PSH frames, and `close` sends FIN.
  class Stream < IO
    # Longest a blocked call sleeps before re-checking its condition. Wakeups
    # are signalled; this only bounds the damage of a lost signal.
    WAIT_CAP = 100.milliseconds

    getter id : UInt32
    getter mux : Mux

    @chunks = Deque(Bytes).new
    @buffered = 0_i64
    @received = 0_i64
    @mutex = Mutex.new
    @signal = Channel(Nil).new(1)
    @peer_fin = false
    @closed = false
    @aborted = false
    @refused = false

    def initialize(@id : UInt32, @mux : Mux, @opened_by_us : Bool)
    end

    # True when this side opened the stream (a forwarded connection), false
    # when the peer did.
    def opened_by_us? : Bool
      @opened_by_us
    end

    # Payload bytes the peer has sent on this stream.
    def received_bytes : Int64
      @mutex.synchronize { @received }
    end

    # True once the peer sent FIN: no more data will arrive.
    def fin? : Bool
      @mutex.synchronize { @peer_fin }
    end

    def closed? : Bool
      @mutex.synchronize { @closed }
    end

    # True when the agent reported that it could not dial the destination for
    # this stream (port forwarding only, see `Mux#mark_connect_error`).
    def refused? : Bool
      @mutex.synchronize { @refused }
    end

    # Records the agent's failed-dial report against this stream.
    def refuse! : Nil
      @mutex.synchronize { @refused = true }
    end

    # Reads forwarded bytes, blocking until some arrive. Returns 0 at the
    # peer's EOF. Raises `IO::Error` once this side closed the stream. When the
    # whole mux goes away a blocked read returns 0, and `Mux#error` says
    # whether the session failed or ended cleanly.
    def read(slice : Bytes) : Int32
      return 0 if slice.empty?
      loop do
        copied = copy_out(slice)
        if copied > 0
          # The bytes left the buffer, so the receive budget they held goes
          # back to the session.
          @mux.return_tokens(copied)
          return copied
        end
        state = @mutex.synchronize { {peer_fin: @peer_fin, closed: @closed, aborted: @aborted} }
        return 0 if state[:peer_fin] || state[:aborted]
        raise IO::Error.new("smux stream #{@id} is closed") if state[:closed]
        select
        when @signal.receive?
        when timeout(WAIT_CAP)
        end
      end
    end

    # Writes forwarded bytes as PSH frames of at most `max_frame_size` bytes.
    # Version 1 has no per-stream send window, so a write only waits for the
    # transport (the SSM send window underneath).
    def write(slice : Bytes) : Nil
      return if slice.empty?
      offset = 0
      while offset < slice.size
        state = @mutex.synchronize { {closed: @closed, aborted: @aborted} }
        raise IO::Error.new("smux stream #{@id} is closed") if state[:closed] || state[:aborted]
        count = Math.min(@mux.max_frame_size, slice.size - offset)
        @mux.send_frame(Command::Psh, @id, slice[offset, count])
        offset += count
      end
    end

    def flush : Nil
      # Every write goes straight to the transport; nothing is buffered here.
    end

    # Sends FIN and forgets the stream. Idempotent.
    def close : Nil
      first = @mutex.synchronize do
        next false if @closed || @aborted
        @closed = true
        true
      end
      return unless first
      wake
      @mux.close_stream(self)
    end

    # Called by the mux when the whole session goes away: unblocks readers and
    # refuses further writes without touching the transport.
    def shutdown : Nil
      @mutex.synchronize { @aborted = true }
      wake
    end

    # Queues payload bytes for `read`. Returns false when they must be dropped:
    # the peer already closed its write side, or this stream is gone. The
    # reference receive loop discards data after FIN too.
    def receive_data(bytes : Bytes) : Bool
      return false if bytes.empty?
      @mutex.synchronize do
        return false if @peer_fin || @closed || @aborted
        @chunks << bytes
        @buffered += bytes.size
        @received += bytes.size
      end
      wake
      true
    end

    # The peer sent FIN.
    def peer_fin! : Nil
      @mutex.synchronize { @peer_fin = true }
      wake
    end

    # Drops and returns the buffered bytes this stream still holds, so the mux
    # can put their receive budget back.
    def take_buffered : Int64
      @mutex.synchronize do
        held = @buffered
        @chunks.clear
        @buffered = 0_i64
        held
      end
    end

    def to_s(io : IO) : Nil
      io << "Smux::Stream(" << @id << ')'
    end

    private def copy_out(slice : Bytes) : Int32
      @mutex.synchronize do
        chunk = @chunks.first?
        next 0 unless chunk
        count = Math.min(chunk.size, slice.size)
        chunk[0, count].copy_to(slice)
        if count == chunk.size
          @chunks.shift
        else
          @chunks[0] = chunk[count, chunk.size - count]
        end
        @buffered -= count
        count
      end
    end

    private def wake : Nil
      select
      when @signal.send(nil)
      else
      end
    end
  end
end
