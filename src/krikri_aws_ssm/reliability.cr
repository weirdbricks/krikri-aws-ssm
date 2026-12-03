require "./errors"

module KrikriAwsSsm
  # Outbound sequencing, acknowledgements, retransmission and RTO, pinned from
  # `src/datachannel/streaming.go` and `src/config/config.go`.
  #
  # One sequence counter is shared by every client stream message (input data,
  # terminal size, handshake response, encryption challenge response); the
  # caller allocates and tracks under its own write lock so a sequence is
  # issued exactly once. Only the queue head is retransmitted.
  class Reliability
    INITIAL_SRTT         = 100.milliseconds
    INITIAL_RTO          = 200.milliseconds
    MIN_RTO              = 50.milliseconds
    MAX_RTO              = 1.second
    CLOCK_GRANULARITY    = 10.milliseconds
    RTT_ALPHA            = 0.125
    RTT_BETA             =  0.25
    DEFAULT_MAX_ATTEMPTS = 3_000
    # Reference plugin: config.go's OutgoingMessageBufferCapacity. The plugin
    # evicts the oldest unacknowledged message at this depth; this shard keeps
    # every message (the send window in `Settings` bounds the queue instead).
    OUTGOING_BUFFER_CAPACITY = 10_000
    # Round-trip samples kept for the transfer statistics. Older samples are
    # overwritten; percentiles describe the most recent window, not the whole
    # session.
    RTT_SAMPLE_CAPACITY = 4_096

    record Pending, bytes : Bytes, sequence : Int64, sent_at : Time::Instant, attempts : Int32

    # Diagnostic view of the outbound channel, updated by `Session#stats`.
    # `bytes_sent`/`bytes_acked` count encoded frames (header plus payload)
    # once: a retransmission is not counted again, so a stalling stream shows
    # fewer wire bytes than actually left the socket.
    # `ack_*` spans are round-trip samples for messages acknowledged without a
    # retransmission (Karn's algorithm), so a retransmission storm shows up as
    # extra `retransmissions` rather than a bogus RTT.
    # `duplicate_acks` counts acknowledgements received for a sequence that
    # was not pending (already acknowledged, or never tracked). It is an
    # observed client-side count, not a verdict: it equals the number of
    # spurious (premature) retransmissions only if the agent acknowledges
    # every copy it receives, and a late ack for an earlier message after a
    # resume may also be counted. Compared with `retransmissions` it helps
    # tell redundant resends from real message loss.
    struct Stats
      getter elapsed : Time::Span
      getter messages_sent : Int64
      getter bytes_sent : Int64
      getter acks : Int64
      getter bytes_acked : Int64
      getter retransmissions : Int64
      getter pending : Int32
      getter pending_bytes : Int64
      getter peak_pending : Int32
      getter ack_idle : Time::Span
      getter ack_samples : Int32
      getter ack_min : Time::Span?
      getter ack_median : Time::Span?
      getter ack_p95 : Time::Span?
      getter ack_max : Time::Span?
      getter duplicate_acks : Int64

      def initialize(@elapsed, @messages_sent, @bytes_sent, @acks, @bytes_acked,
                     @retransmissions, @pending, @pending_bytes, @peak_pending, @ack_idle,
                     @ack_samples, @ack_min, @ack_median, @ack_p95, @ack_max,
                     @duplicate_acks : Int64 = 0_i64)
      end

      # Acknowledgements per second since the channel was created.
      def acks_per_second : Float64
        seconds = @elapsed.total_seconds
        seconds > 0 ? @acks / seconds : 0.0
      end
    end

    class RetransmissionTimeout < Error
    end

    getter next_sequence : Int64 = 0
    getter retransmission_timeout : Time::Span
    getter srtt : Time::Span
    getter rtt_variation : Time::Span

    def initialize(@max_attempts : Int32 = DEFAULT_MAX_ATTEMPTS,
                   @now : Proc(Time::Instant) = -> { Time.instant },
                   min_retransmission_timeout : Time::Span = MIN_RTO)
      unless min_retransmission_timeout > Time::Span.zero && min_retransmission_timeout <= MAX_RTO
        raise ArgumentError.new("min_retransmission_timeout must be in (0, #{MAX_RTO}]")
      end
      @min_rto = min_retransmission_timeout
      @queue = Deque(Pending).new
      @mutex = Mutex.new
      @srtt = INITIAL_SRTT
      @rtt_variation = Time::Span.zero
      @retransmission_timeout = Math.max(INITIAL_RTO, @min_rto)
      @started_at = @now.call
      @messages_sent = 0_i64
      @bytes_sent = 0_i64
      @pending_bytes = 0_i64
      @acks = 0_i64
      @bytes_acked = 0_i64
      @retransmissions = 0_i64
      @duplicate_acks = 0_i64
      @peak_pending = 0
      @last_ack_at = @started_at
      @samples = Array(Time::Span).new(RTT_SAMPLE_CAPACITY)
      @sample_cursor = 0
      @room = Channel(Nil).new(1)
      @waiter_mutex = Mutex.new
      @waiters = Array(Channel(Nil)).new
      @head_changed = Channel(Nil).new(1)
    end

    # Allocate the next outbound sequence number.
    def allocate : Int64
      @mutex.synchronize do
        sequence = @next_sequence
        @next_sequence += 1
        sequence
      end
    end

    def track(sequence : Int64, bytes : Bytes) : Nil
      @mutex.synchronize do
        # A new stream starts the ack-stall clock even if the channel sat
        # idle for longer than the deadline beforehand.
        was_empty = @queue.empty?
        now = @now.call
        @last_ack_at = now if was_empty
        @queue << Pending.new(bytes, sequence, now, 0)
        @pending_bytes += bytes.size
        @messages_sent += 1
        @bytes_sent += bytes.size
        @peak_pending = @queue.size if @queue.size > @peak_pending
        notify_head_changed if was_empty
      end
    end

    # Roll back a frame that was tracked before a send failed, so a sequence
    # the agent never saw does not sit in the retransmission queue.
    def untrack(sequence : Int64) : Nil
      @mutex.synchronize do
        index = @queue.index { |pending| pending.sequence == sequence }
        next unless index
        pending = @queue.delete_at(index)
        @pending_bytes -= pending.bytes.size
        @messages_sent -= 1
        @bytes_sent -= pending.bytes.size
        notify_head_changed if index == 0
      end
    end

    # Remove the acknowledged message and refresh the RTO from its round trip.
    # Returns false for an unknown (already acknowledged) sequence, which is
    # counted in `Stats#duplicate_acks`.
    def acknowledge(sequence : Int64) : Bool
      acked = @mutex.synchronize do
        # The agent acknowledges in order, so the common case is the head.
        # Falling back to a scan keeps a late ack for an earlier message
        # working without a lookup table.
        index = if !@queue.empty? && @queue[0].sequence == sequence
                  0
                else
                  @queue.index { |pending| pending.sequence == sequence }
                end
        if index
          pending = @queue[index]
          if index == 0
            @queue.shift
          else
            @queue.delete_at(index)
          end
          # Karn's algorithm: a retransmitted message's sample belongs to
          # neither send, so it would skew the RTO.
          now = @now.call
          record_rtt(now - pending.sent_at) if pending.attempts.zero?
          @last_ack_at = now
          @acks += 1
          @bytes_acked += pending.bytes.size
          @pending_bytes -= pending.bytes.size
          notify_head_changed if index == 0
          true
        else
          @duplicate_acks += 1
          false
        end
      end
      notify_room if acked
      acked
    end

    # Returns the head's bytes when its RTO has elapsed, refreshing its send
    # time and attempt count. Raises `RetransmissionTimeout` after
    # `max_attempts` gives up.
    def retransmission : Bytes?
      @mutex.synchronize do
        return if @queue.empty?
        head = @queue[0]
        now = @now.call
        return if now - head.sent_at < @retransmission_timeout

        attempts = head.attempts + 1
        if attempts > @max_attempts
          raise RetransmissionTimeout.new(
            "message #{head.sequence} was resent #{@max_attempts} times without acknowledgement")
        end
        @queue[0] = Pending.new(head.bytes, head.sequence, now, attempts)
        @retransmissions += 1
        head.bytes
      end
    end

    # When the queue head's retransmission timeout expires, or nil with
    # nothing pending. Only the head is ever resent, so this is the single
    # deadline a timer needs; it moves when the head is acknowledged, the
    # head is resent, or the RTO is re-estimated.
    def next_retransmission_at : Time::Instant?
      @mutex.synchronize do
        head = @queue[0]?
        head.sent_at + @retransmission_timeout if head
      end
    end

    # Signalled (one buffered token) when the head or its deadline changes:
    # a frame tracked onto an empty queue, the head acknowledged or rolled
    # back, or `wake`. A deadline-driven timer selects on it and recomputes
    # `next_retransmission_at`.
    def head_changed : Channel(Nil)
      @head_changed
    end

    def pending : Int32
      @mutex.synchronize { @queue.size }
    end

    # Encoded bytes still awaiting acknowledgement, the send-window input.
    def pending_bytes : Int64
      @mutex.synchronize { @pending_bytes }
    end

    # Time since the last acknowledgement. With `pending > 0` this detects an
    # ack-stalled stream; `Session` closes one after `idle_timeout`.
    def ack_idle : Time::Span
      @mutex.synchronize { @now.call - @last_ack_at }
    end

    # Block until `acknowledge` frees a slot (or `wake` is called because the
    # session closed). The caller re-checks its pending count and
    # `Session#closed?`. Every blocked waiter is woken by each notification;
    # the sticky `@room` token additionally covers a notification that lands
    # between the caller's re-check and this registration. The 100ms timeout
    # is a safety net.
    def await_room : Nil
      mine = Channel(Nil).new(1)
      @waiter_mutex.synchronize { @waiters << mine }
      begin
        select
        when mine.receive?
        when @room.receive?
        when timeout(100.milliseconds)
        end
      ensure
        @waiter_mutex.synchronize { @waiters.delete(mine) }
      end
    end

    # Wake every `await_room` waiter. Called on close so a blocked writer
    # observes the closed session instead of hanging on acknowledgements that
    # will never arrive.
    def wake : Nil
      notify_room
      notify_head_changed
    end

    def pending_sequences : Array(Int64)
      @mutex.synchronize { @queue.map(&.sequence) }
    end

    def attempts_for(sequence : Int64) : Int32?
      @mutex.synchronize do
        @queue.find { |pending| pending.sequence == sequence }.try(&.attempts)
      end
    end

    def stats : Stats
      # Copy under the lock, sort outside it: the sort is O(n log n) over up
      # to RTT_SAMPLE_CAPACITY samples and must not stall track/acknowledge.
      samples, c = @mutex.synchronize do
        now = @now.call
        {@samples.dup, {
          elapsed: now - @started_at, messages_sent: @messages_sent,
          bytes_sent: @bytes_sent, acks: @acks, bytes_acked: @bytes_acked,
          retransmissions: @retransmissions, pending: @queue.size,
          pending_bytes: @pending_bytes, peak_pending: @peak_pending,
          ack_idle: now - @last_ack_at, duplicate_acks: @duplicate_acks,
        }}
      end
      samples.sort!
      Stats.new(
        elapsed: c[:elapsed],
        messages_sent: c[:messages_sent],
        bytes_sent: c[:bytes_sent],
        acks: c[:acks],
        bytes_acked: c[:bytes_acked],
        retransmissions: c[:retransmissions],
        pending: c[:pending],
        pending_bytes: c[:pending_bytes],
        peak_pending: c[:peak_pending],
        ack_idle: c[:ack_idle],
        ack_samples: samples.size,
        ack_min: samples.first?,
        ack_median: percentile(samples, 0.50),
        ack_p95: percentile(samples, 0.95),
        ack_max: samples.last?,
        duplicate_acks: c[:duplicate_acks],
      )
    end

    private def percentile(sorted : Array(Time::Span), fraction : Float64) : Time::Span?
      return if sorted.empty?
      index = ((sorted.size - 1) * fraction).round.to_i
      sorted[index]
    end

    private def record_rtt(rtt : Time::Span) : Nil
      if @samples.size < RTT_SAMPLE_CAPACITY
        @samples << rtt
      else
        @samples[@sample_cursor] = rtt
        @sample_cursor = (@sample_cursor + 1) % RTT_SAMPLE_CAPACITY
      end
      update_rto(rtt)
    end

    # Non-blocking, so it is safe under the queue mutex.
    private def notify_head_changed : Nil
      select
      when @head_changed.send(nil)
      else
      end
    end

    private def notify_room : Nil
      select
      when @room.send(nil)
      else
      end
      @waiter_mutex.synchronize do
        @waiters.each do |waiter|
          select
          when waiter.send(nil)
          else
          end
        end
      end
    end

    # Jacobson/Karels with the bridge's 50ms..1s clamp.
    private def update_rto(rtt : Time::Span) : Nil
      difference = (rtt - @srtt).abs
      @rtt_variation = @rtt_variation * (1 - RTT_BETA) + difference * RTT_BETA
      @srtt = @srtt * (1 - RTT_ALPHA) + rtt * RTT_ALPHA
      rto = @srtt + Math.max(CLOCK_GRANULARITY, @rtt_variation * 4)
      @retransmission_timeout = rto.clamp(@min_rto, MAX_RTO)
    end
  end

  # In-order delivery with gap buffering, matching `HandleOutputMessage`:
  # `seq == expected` delivers and advances; `seq > expected` buffers;
  # `seq < expected` is a duplicate. Buffer overflow drops the message.
  class InboundSequencer(T)
    enum Disposition
      Delivered
      Buffered
      Duplicate
      Overflow
    end

    # `first` is the delivered item and `rest` the frames a closed gap
    # released after it (nil unless a gap drained), so the common ordered,
    # duplicate and buffered outcomes allocate nothing. The sequencer's state
    # is fully advanced before an Acceptance exists: a caller that raises
    # mid-`each` leaves nothing half-applied.
    struct Acceptance(T)
      getter disposition : Disposition
      @first : T?
      @rest : Array(T)?

      def initialize(@disposition : Disposition, @first : T? = nil, @rest : Array(T)? = nil)
      end

      def each(& : T ->) : Nil
        return unless @disposition.delivered?
        yield @first.as(T)
        @rest.try &.each { |entry| yield entry }
      end

      def items : Array(T)
        result = [] of T
        each { |item| result << item }
        result
      end
    end

    # A buffered item and the bytes it holds, so the buffer can be metered
    # against the same limit as delivered output.
    private record Entry(T), item : T, size : Int64

    getter expected : Int64 = 0
    # Bytes currently held for out-of-order items.
    getter buffered_bytes : Int64 = 0

    def initialize(@capacity : Int32 = 10_000, @max_bytes : Int64 = Int64::MAX)
      @buffer = {} of Int64 => Entry(T)
    end

    def accept(sequence : Int64, item : T, size : Int64 = 0) : Acceptance(T)
      if sequence < @expected
        Acceptance(T).new(Disposition::Duplicate)
      elsif sequence == @expected
        deliver(sequence, item)
      elsif existing = @buffer[sequence]?
        # A retransmit of a frame already buffered replaces it; classifying
        # it as Overflow dropped a frame the agent is still waiting on.
        added = size - existing.size
        if @buffered_bytes + added > @max_bytes
          Acceptance(T).new(Disposition::Overflow)
        else
          @buffered_bytes += added
          @buffer[sequence] = Entry(T).new(item, size)
          Acceptance(T).new(Disposition::Buffered)
        end
      elsif @buffer.size >= @capacity || @buffered_bytes + size > @max_bytes
        Acceptance(T).new(Disposition::Overflow)
      else
        @buffer[sequence] = Entry(T).new(item, size)
        @buffered_bytes += size
        Acceptance(T).new(Disposition::Buffered)
      end
    end

    def buffered : Int32
      @buffer.size
    end

    private def deliver(sequence : Int64, item : T) : Acceptance(T)
      @expected = sequence + 1
      rest = nil
      while entry = @buffer.delete(@expected)
        (rest ||= [] of T) << entry.item
        @buffered_bytes -= entry.size
        @expected += 1
      end
      Acceptance(T).new(Disposition::Delivered, item, rest)
    end
  end
end
