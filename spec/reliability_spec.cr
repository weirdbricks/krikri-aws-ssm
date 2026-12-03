require "./spec_helper"

describe KrikriAwsSsm::Chunker do
  it "returns no chunks for empty input" do
    assert_empty KrikriAwsSsm::Chunker.chunks(Bytes.empty, 4)
  end

  it "returns the input unchanged when it fits" do
    assert_equal [Bytes[1, 2, 3]], KrikriAwsSsm::Chunker.chunks(Bytes[1, 2, 3], 4)
  end

  it "splits at the configured payload size" do
    bytes = Bytes.new(10, &.to_u8)
    chunks = KrikriAwsSsm::Chunker.chunks(bytes, 4)
    assert_equal [4, 4, 2], chunks.map(&.size)
    assert_equal bytes, chunks.reduce(Bytes.empty) { |acc, chunk| acc + chunk }
  end

  it "rejects a non-positive chunk size" do
    assert_raises(ArgumentError) { KrikriAwsSsm::Chunker.chunks(Bytes[1], 0) }
  end

  it "each_chunk yields nothing for empty input" do
    count = 0
    KrikriAwsSsm::Chunker.each_chunk(Bytes.empty, 4) { count += 1 }
    assert_equal 0, count
  end

  it "each_chunk yields exact multiples and a short final chunk" do
    sizes = [] of Int32
    KrikriAwsSsm::Chunker.each_chunk(Bytes.new(8, 1_u8), 4) { |chunk| sizes << chunk.size }
    assert_equal [4, 4], sizes
    sizes.clear
    KrikriAwsSsm::Chunker.each_chunk(Bytes.new(9, 1_u8), 4) { |chunk| sizes << chunk.size }
    assert_equal [4, 4, 1], sizes
  end

  it "each_chunk yields views in order and rejects a non-positive size" do
    bytes = Bytes.new(5, &.to_u8)
    got = [] of Bytes
    KrikriAwsSsm::Chunker.each_chunk(bytes, 2) { |chunk| got << chunk }
    assert_equal [Bytes[0, 1], Bytes[2, 3], Bytes[4]], got
    assert_raises(ArgumentError) do
      KrikriAwsSsm::Chunker.each_chunk(Bytes[1], 0) { }
    end
  end
end

describe KrikriAwsSsm::Reliability do
  it "retransmits only the head after the initial 200ms RTO" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    first = reliability.allocate
    second = reliability.allocate
    reliability.track(first, Bytes[1])
    reliability.track(second, Bytes[2])

    clock += 150.milliseconds
    assert_nil reliability.retransmission
    clock += 60.milliseconds
    assert_equal Bytes[1], reliability.retransmission
    assert_equal 1, reliability.attempts_for(first)
    assert_equal 0, reliability.attempts_for(second)
    assert_equal [first, second], reliability.pending_sequences
  end

  it "rolls back a tracked frame when its send fails" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    sequence = reliability.allocate
    reliability.track(sequence, Bytes[1, 2, 3])
    assert_equal 1, reliability.pending
    assert_equal 3_i64, reliability.pending_bytes

    reliability.untrack(sequence)
    assert_equal 0, reliability.pending
    assert_equal 0_i64, reliability.pending_bytes
    assert_empty reliability.pending_sequences
  end

  it "updates the RTO with the Jacobson/Karels formula" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    sequence = reliability.allocate
    reliability.track(sequence, Bytes[1])
    clock += 210.milliseconds

    assert reliability.acknowledge(sequence)
    # srtt = 113.75ms, rttvar = 27.5ms, rto = srtt + 4*rttvar = 223.75ms
    assert_equal 113.75.milliseconds, reliability.srtt
    assert_equal 27.5.milliseconds, reliability.rtt_variation
    assert_equal 223.75.milliseconds, reliability.retransmission_timeout
    assert_equal 0, reliability.pending
  end

  it "clamps the RTO to 50ms..1s, matching config.go's MaxTransmissionTimeout" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    50.times do
      fast = reliability.allocate
      reliability.track(fast, Bytes[1])
      clock += 1.millisecond
      reliability.acknowledge(fast)
    end
    assert_equal 50.milliseconds, reliability.retransmission_timeout

    slow = reliability.allocate
    reliability.track(slow, Bytes[2])
    clock += 2.minutes
    reliability.acknowledge(slow)
    assert_equal 1.second, reliability.retransmission_timeout
  end

  it "holds the RTO at a configured floor after fast round trips" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock },
      min_retransmission_timeout: 150.milliseconds)
    assert_equal 200.milliseconds, reliability.retransmission_timeout
    60.times do
      fast = reliability.allocate
      reliability.track(fast, Bytes[1])
      clock += 20.milliseconds
      reliability.acknowledge(fast)
    end
    assert_equal 150.milliseconds, reliability.retransmission_timeout

    # The default floor would have clamped the same samples to 50ms.
    default_clock = Time::Instant.new(0_i64, 0_i32)
    default = KrikriAwsSsm::Reliability.new(now: -> { default_clock })
    60.times do
      fast = default.allocate
      default.track(fast, Bytes[1])
      default_clock += 20.milliseconds
      default.acknowledge(fast)
    end
    assert_equal 50.milliseconds, default.retransmission_timeout
  end

  it "does not retransmit before the configured floor elapses" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock },
      min_retransmission_timeout: 150.milliseconds)
    20.times do
      fast = reliability.allocate
      reliability.track(fast, Bytes[1])
      clock += 20.milliseconds
      reliability.acknowledge(fast)
    end
    sequence = reliability.allocate
    reliability.track(sequence, Bytes[9])

    clock += 100.milliseconds
    assert_nil reliability.retransmission
    clock += 51.milliseconds
    assert_equal Bytes[9], reliability.retransmission
  end

  it "raises the initial RTO to a floor above 200ms" do
    reliability = KrikriAwsSsm::Reliability.new(min_retransmission_timeout: 300.milliseconds)
    assert_equal 300.milliseconds, reliability.retransmission_timeout
  end

  it "rejects a retransmission floor outside 0..MAX_RTO" do
    [Time::Span.zero, -1.millisecond, 1001.milliseconds].each do |floor|
      assert_raises(ArgumentError) do
        KrikriAwsSsm::Reliability.new(min_retransmission_timeout: floor)
      end
    end
  end

  it "keeps every unacknowledged message instead of dropping the oldest" do
    reliability = KrikriAwsSsm::Reliability.new
    capacity = KrikriAwsSsm::Reliability::OUTGOING_BUFFER_CAPACITY
    (capacity + 5).times do
      reliability.track(reliability.allocate, Bytes[1])
    end

    # The reference plugin drops the head here, which abandons a message the
    # agent is still waiting for; the writer waits for room instead.
    assert_equal capacity + 5, reliability.pending
    assert_equal 0_i64, reliability.pending_sequences.first
  end

  it "reports transfer statistics and wakes a writer when an ack frees room" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    sequence = reliability.allocate
    reliability.track(sequence, Bytes.new(10))
    clock += 25.milliseconds

    assert_equal 1_i64, reliability.stats.messages_sent
    assert_equal 10_i64, reliability.stats.bytes_sent
    assert_equal 10_i64, reliability.stats.pending_bytes
    assert_equal 1, reliability.stats.peak_pending

    assert reliability.acknowledge(sequence)
    stats = reliability.stats
    assert_equal 1_i64, stats.acks
    assert_equal 10_i64, stats.bytes_acked
    assert_equal 0_i64, stats.pending_bytes
    assert_equal 1, stats.ack_samples
    assert_equal 25.milliseconds, stats.ack_min
    assert_equal 0, stats.pending
    assert stats.acks_per_second > 0.0
  end

  it "does not sample the round trip of a retransmitted message" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    sequence = reliability.allocate
    reliability.track(sequence, Bytes[1])
    clock += 300.milliseconds
    reliability.retransmission
    clock += 20.milliseconds
    reliability.acknowledge(sequence)

    assert_equal 0, reliability.stats.ack_samples
    assert_equal 1_i64, reliability.stats.retransmissions
  end

  it "returns false for an already acknowledged sequence" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    sequence = reliability.allocate
    reliability.track(sequence, Bytes[1])
    assert reliability.acknowledge(sequence)
    refute reliability.acknowledge(sequence)
  end

  it "counts a duplicate ack after a normal ack" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    sequence = reliability.allocate
    reliability.track(sequence, Bytes[1])
    reliability.acknowledge(sequence)
    reliability.acknowledge(sequence)

    assert_equal 1_i64, reliability.stats.duplicate_acks
    assert_equal 1_i64, reliability.stats.acks
  end

  it "counts an ack for a sequence that was never tracked" do
    reliability = KrikriAwsSsm::Reliability.new
    refute reliability.acknowledge(42_i64)

    assert_equal 1_i64, reliability.stats.duplicate_acks
    assert_equal 0_i64, reliability.stats.acks
  end

  it "does not count normal acks as duplicates" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    3.times do
      sequence = reliability.allocate
      reliability.track(sequence, Bytes[1])
      reliability.acknowledge(sequence)
    end

    assert_equal 0_i64, reliability.stats.duplicate_acks
    assert_equal 3_i64, reliability.stats.acks
  end

  it "shows a spurious retransmission as one retransmission and one duplicate ack" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    sequence = reliability.allocate
    reliability.track(sequence, Bytes[1])
    clock += 300.milliseconds
    assert reliability.retransmission
    # The agent received both copies and acknowledges each.
    assert reliability.acknowledge(sequence)
    refute reliability.acknowledge(sequence)

    stats = reliability.stats
    assert_equal 1_i64, stats.retransmissions
    assert_equal 1_i64, stats.duplicate_acks
    assert_equal 1_i64, stats.acks
  end

  it "gives up after the configured attempt count" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(1, -> { clock })
    sequence = reliability.allocate
    reliability.track(sequence, Bytes[1])
    clock += 1.second
    assert_equal Bytes[1], reliability.retransmission
    clock += 1.second
    error = assert_raises(KrikriAwsSsm::Reliability::RetransmissionTimeout) do
      reliability.retransmission
    end
    assert_match(/message 0 was resent 1 times/, error.message.to_s)
  end

  it "issues every sequence exactly once under concurrent allocation" do
    reliability = KrikriAwsSsm::Reliability.new
    results = Channel(Array(Int64)).new(4)
    4.times do
      spawn do
        values = Array(Int64).new(500)
        500.times { values << reliability.allocate }
        results.send(values)
      end
    end
    all = Array(Int64).new(2000)
    4.times { all.concat(results.receive) }
    assert_equal 2000, all.size
    assert_equal 2000, all.uniq.size
    assert_equal (0_i64...2000_i64).to_a, all.sort
  end
end

describe KrikriAwsSsm::InboundSequencer do
  it "delivers in order and drains buffered messages" do
    sequencer = KrikriAwsSsm::InboundSequencer(String).new
    assert_equal KrikriAwsSsm::InboundSequencer::Disposition::Buffered,
      sequencer.accept(1_i64, "b").disposition
    acceptance = sequencer.accept(0_i64, "a")
    assert_equal KrikriAwsSsm::InboundSequencer::Disposition::Delivered, acceptance.disposition
    assert_equal ["a", "b"], acceptance.items
    assert_equal 2_i64, sequencer.expected
    assert_equal 0, sequencer.buffered
  end

  it "yields in-order frames one at a time and advances the expected sequence" do
    sequencer = KrikriAwsSsm::InboundSequencer(String).new
    seen = [] of String
    3.times do |index|
      acceptance = sequencer.accept(index.to_i64, "m#{index}")
      assert_equal KrikriAwsSsm::InboundSequencer::Disposition::Delivered, acceptance.disposition
      acceptance.each { |item| seen << item }
      assert_equal index + 1_i64, sequencer.expected
    end
    assert_equal ["m0", "m1", "m2"], seen
  end

  it "yields nothing for duplicate, buffered and overflow outcomes" do
    sequencer = KrikriAwsSsm::InboundSequencer(String).new(1)
    sequencer.accept(0_i64, "a")
    [sequencer.accept(0_i64, "a"), sequencer.accept(2_i64, "c"), sequencer.accept(3_i64, "d")].each do |acceptance|
      yielded = 0
      acceptance.each { |_| yielded += 1 }
      assert_equal 0, yielded
    end
    assert_equal 1_i64, sequencer.expected
    assert_equal 1, sequencer.buffered
  end

  it "drains several buffered frames in order when a gap closes" do
    sequencer = KrikriAwsSsm::InboundSequencer(String).new
    sequencer.accept(3_i64, "d", 1)
    sequencer.accept(1_i64, "b", 1)
    sequencer.accept(2_i64, "c", 1)
    seen = [] of String
    sequencer.accept(0_i64, "a", 1).each { |item| seen << item }
    assert_equal ["a", "b", "c", "d"], seen
    assert_equal 4_i64, sequencer.expected
    assert_equal 0, sequencer.buffered
    assert_equal 0_i64, sequencer.buffered_bytes
  end

  it "leaves the sequencer consistent when delivery raises mid-drain" do
    sequencer = KrikriAwsSsm::InboundSequencer(String).new
    sequencer.accept(1_i64, "b", 1)
    sequencer.accept(2_i64, "c", 1)
    seen = [] of String
    assert_raises(Exception) do
      sequencer.accept(0_i64, "a", 1).each do |item|
        seen << item
        raise "boom" if item == "b"
      end
    end
    assert_equal ["a", "b"], seen
    assert_equal 3_i64, sequencer.expected
    assert_equal 0, sequencer.buffered
    assert_equal 0_i64, sequencer.buffered_bytes
    assert_equal KrikriAwsSsm::InboundSequencer::Disposition::Duplicate, sequencer.accept(2_i64, "c").disposition
    assert_equal ["d"], sequencer.accept(3_i64, "d").items
  end

  it "drops duplicates without delivering them" do
    sequencer = KrikriAwsSsm::InboundSequencer(String).new
    sequencer.accept(0_i64, "a")
    acceptance = sequencer.accept(0_i64, "a")
    assert_equal KrikriAwsSsm::InboundSequencer::Disposition::Duplicate, acceptance.disposition
    assert_empty acceptance.items
  end

  it "does not buffer past capacity" do
    sequencer = KrikriAwsSsm::InboundSequencer(String).new(1)
    sequencer.accept(1_i64, "b")
    acceptance = sequencer.accept(2_i64, "c")
    assert_equal KrikriAwsSsm::InboundSequencer::Disposition::Overflow, acceptance.disposition
    assert_equal 1, sequencer.buffered
  end

  it "replaces a buffered retransmit instead of overflowing the buffer" do
    sequencer = KrikriAwsSsm::InboundSequencer(String).new(1)
    assert_equal KrikriAwsSsm::InboundSequencer::Disposition::Buffered,
      sequencer.accept(1_i64, "b", 1).disposition

    acceptance = sequencer.accept(1_i64, "b2", 2)
    assert_equal KrikriAwsSsm::InboundSequencer::Disposition::Buffered, acceptance.disposition
    assert_equal 2_i64, sequencer.buffered_bytes
    assert_equal ["a", "b2"], sequencer.accept(0_i64, "a", 1).items
  end

  it "meters buffered bytes against the byte limit" do
    sequencer = KrikriAwsSsm::InboundSequencer(String).new(max_bytes: 5)
    assert_equal KrikriAwsSsm::InboundSequencer::Disposition::Buffered,
      sequencer.accept(1_i64, "aa", 3).disposition
    assert_equal 3_i64, sequencer.buffered_bytes

    acceptance = sequencer.accept(2_i64, "bb", 3)
    assert_equal KrikriAwsSsm::InboundSequencer::Disposition::Overflow, acceptance.disposition
    assert_equal 3_i64, sequencer.buffered_bytes

    acceptance = sequencer.accept(0_i64, "z", 1)
    assert_equal ["z", "aa"], acceptance.items
    assert_equal 0_i64, sequencer.buffered_bytes
  end
end

describe KrikriAwsSsm::StreamUrl do
  it "detects every presigned query parameter the reference checks" do
    KrikriAwsSsm::StreamUrl::PRESIGNED_PARAMS.each do |param|
      assert KrikriAwsSsm::StreamUrl.presigned?("wss://host/x?#{param}=value"), param
    end
    refute KrikriAwsSsm::StreamUrl.presigned?("wss://host/x")
  end

  it "decodes query names and ignores a malformed URL" do
    assert KrikriAwsSsm::StreamUrl.presigned?("wss://host/x?X%2DAmz%2DSignature=secret")
    refute KrikriAwsSsm::StreamUrl.presigned?("wss://host/x?X-Amz-Signature-Other=value")
    refute KrikriAwsSsm::StreamUrl.presigned?("http://foo:bar/x?X-Amz-Signature=secret")
  end

  it "keeps the path and query in the request target" do
    uri = KrikriAwsSsm::StreamUrl.parse("wss://host:8443/v1/data-channel/s-1?A=B")
    assert_equal "/v1/data-channel/s-1?A=B", KrikriAwsSsm::StreamUrl.request_target(uri)
    assert_equal "host:8443", KrikriAwsSsm::StreamUrl.authority(uri)
  end

  it "rejects malformed StreamUrls at parse time" do
    [
      "//host/path",               # no scheme
      "wss:///path",               # no host
      "wss://user:pass@host/path", # userinfo
      "wss://host:notaport/path",  # invalid port
    ].each do |raw|
      assert_raises(KrikriAwsSsm::ProtocolError, raw) do
        KrikriAwsSsm::StreamUrl.parse(raw)
      end
    end
  end

  it "accepts a wss URL on an AWS host" do
    uri = KrikriAwsSsm::StreamUrl.parse("wss://ssmmessages.us-east-1.amazonaws.com/v1/data-channel/s")
    KrikriAwsSsm::StreamUrl.validate!(uri, false)
  end

  it "refuses a plain ws URL unless an insecure test endpoint is configured" do
    uri = KrikriAwsSsm::StreamUrl.parse("ws://127.0.0.1:1234/data")
    assert_raises(KrikriAwsSsm::ProtocolError) { KrikriAwsSsm::StreamUrl.validate!(uri, false) }
    KrikriAwsSsm::StreamUrl.validate!(uri, true)
  end

  it "refuses a non-AWS host in production" do
    uri = KrikriAwsSsm::StreamUrl.parse("wss://evil.example.com/data")
    error = assert_raises(KrikriAwsSsm::ProtocolError) do
      KrikriAwsSsm::StreamUrl.validate!(uri, false)
    end
    assert_match(/not an AWS Session Manager endpoint/, error.message.to_s)
  end

  it "builds the exact Host value, adding a non-default port only" do
    aws = KrikriAwsSsm::StreamUrl.parse("wss://ssmmessages.us-east-1.amazonaws.com/v1/data-channel/s")
    assert_equal "ssmmessages.us-east-1.amazonaws.com", KrikriAwsSsm::StreamUrl.authority(aws)
    local = KrikriAwsSsm::StreamUrl.parse("ws://127.0.0.1:9/data")
    assert_equal "127.0.0.1:9", KrikriAwsSsm::StreamUrl.authority(local)
  end

  it "redacts the query string" do
    uri = KrikriAwsSsm::StreamUrl.parse("wss://host/path?X-Amz-Signature=secret")
    assert_equal "wss://host/path", KrikriAwsSsm::StreamUrl.redact(uri)
  end
end

describe "Reliability#next_retransmission_at" do
  it "is nil with nothing pending" do
    clock = Time::Instant.new(0_i64, 0_i32)
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    assert_nil reliability.next_retransmission_at
  end

  it "is the head's send time plus the RTO and moves when the head is acked or resent" do
    clock = Time::Instant.new(0_i64, 0_i32)
    start = clock
    reliability = KrikriAwsSsm::Reliability.new(now: -> { clock })
    first = reliability.allocate
    second = reliability.allocate
    reliability.track(first, Bytes[1])
    clock += 30.milliseconds
    reliability.track(second, Bytes[2])
    assert_equal start + 200.milliseconds, reliability.next_retransmission_at

    # An ack of the non-head keeps the head's send time; only a fresh RTO
    # estimate can move the deadline.
    reliability.acknowledge(second)
    assert_equal start + reliability.retransmission_timeout, reliability.next_retransmission_at

    # A resend refreshes the send time: a full RTO from now, one frame only.
    clock += 200.milliseconds
    assert_equal Bytes[1], reliability.retransmission
    assert_nil reliability.retransmission
    assert_equal clock + reliability.retransmission_timeout, reliability.next_retransmission_at

    reliability.acknowledge(first)
    assert_nil reliability.next_retransmission_at
  end

  it "signals head_changed on an empty-queue track and on a head ack, not on a non-head ack" do
    reliability = KrikriAwsSsm::Reliability.new
    signal = reliability.head_changed
    drained = -> { select
    when signal.receive? then true
    else
      false
    end }

    first = reliability.allocate
    second = reliability.allocate
    reliability.track(first, Bytes[1])
    assert drained.call
    reliability.track(second, Bytes[2])
    refute drained.call
    reliability.acknowledge(second)
    refute drained.call
    reliability.acknowledge(first)
    assert drained.call
  end
end
