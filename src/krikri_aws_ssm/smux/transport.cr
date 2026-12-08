require "./frame"

module KrikriAwsSsm::Smux
  # The ordered, reliable byte pipe a mux frames over.
  #
  # `read` writes at most `buffer.size` bytes from the next position of the
  # stream into `buffer` and returns how many it wrote, or 0 at end of stream.
  # `write` must send every byte of `bytes`: the mux writes one whole frame per
  # call and serializes calls, so an implementation needs no lock of its own.
  # `close` releases the underlying resource and is idempotent.
  abstract class Transport
    abstract def read(buffer : Bytes) : Int32
    abstract def write(bytes : Bytes) : Nil
    abstract def close : Nil
  end

  # A transport over a pair of `IO`s: `input` is read, `output` is written.
  # For a duplex socket or a pipe end, both are the same IO.
  class IOTransport < Transport
    def initialize(@input : IO, @output : IO = @input)
    end

    def read(buffer : Bytes) : Int32
      @input.read(buffer)
    end

    def write(bytes : Bytes) : Nil
      @output.write(bytes)
      @output.flush
    end

    def close : Nil
      close_quietly(@input)
      close_quietly(@output)
    end

    private def close_quietly(io : IO) : Nil
      io.close
    rescue IO::Error
      # Releasing a pipe that the peer already closed is not a failure.
    end
  end

  # A transport over an in-process queue: `push` hands the peer's bytes to the
  # mux and every frame the mux writes goes to the `sink` callback.
  #
  # The in-process agent in `krikri-aws-ssm/testing` uses it to stand in for the
  # SSM agent's byte pipe to smux; a caller that already has its own framing
  # (an in-memory pipe, a queue) can use it too. The queue is unbounded, so a
  # producer must not outrun the mux forever, exactly as with a socket buffer.
  class QueueTransport < Transport
    def initialize(@sink : Bytes ->)
      @queue = Deque(Bytes).new
      @mutex = Mutex.new
      @signal = Channel(Nil).new(1)
      @finished = false
      @closed = false
    end

    # The peer sent `bytes`. Never blocks: the mux reader drains the queue.
    def push(bytes : Bytes) : Nil
      return if bytes.empty?
      @mutex.synchronize { @queue << bytes.dup }
      wake
    end

    # The peer's byte stream ended; `read` returns 0 once the queue drains.
    def finish : Nil
      @mutex.synchronize { @finished = true }
      wake
    end

    def read(buffer : Bytes) : Int32
      loop do
        count = @mutex.synchronize do
          head = @queue.shift?
          next 0 unless head
          written = Math.min(head.size, buffer.size)
          head[0, written].copy_to(buffer)
          @queue.unshift(head[written, head.size - written]) if written < head.size
          written
        end
        return count if count > 0
        return 0 if @mutex.synchronize { @finished || @closed }
        @signal.receive?
      end
    end

    def write(bytes : Bytes) : Nil
      raise IO::Error.new("smux transport is closed") if @mutex.synchronize { @closed }
      @sink.call(bytes)
    end

    def close : Nil
      @mutex.synchronize { @closed = true }
      wake
    end

    private def wake : Nil
      select
      when @signal.send(nil)
      else
      end
    end
  end
end
