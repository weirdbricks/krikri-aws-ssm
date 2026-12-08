require "./spec_helper"

module SmuxSpecData
  # One in-process mux pair: each side writes into the other's pipe, so every
  # frame crosses a real byte stream (including the chunking an SSM data
  # channel applies).
  def self.pair(client_config : KrikriAwsSsm::Smux::Config = KrikriAwsSsm::Smux::Config.new,
                server_config : KrikriAwsSsm::Smux::Config = client_config) : {KrikriAwsSsm::Smux::Mux, KrikriAwsSsm::Smux::Mux}
    client_read, client_write = IO.pipe
    server_read, server_write = IO.pipe
    client = KrikriAwsSsm::Smux::Mux.new(KrikriAwsSsm::Smux::IOTransport.new(client_read, server_write),
      role: KrikriAwsSsm::Smux::Role::Client, config: client_config)
    server = KrikriAwsSsm::Smux::Mux.new(KrikriAwsSsm::Smux::IOTransport.new(server_read, client_write),
      role: KrikriAwsSsm::Smux::Role::Server, config: server_config)
    {client, server}
  end

  # Reads exactly `size` bytes, stopping early only at EOF. A spec that reads a
  # known length never has to wait for a FIN. The blocking read runs on its own
  # fiber so a stalled stream fails the spec instead of hanging the suite.
  def self.read_exactly(stream : IO, size : Int32, timeout : Time::Span = 10.seconds) : Bytes
    result = Channel(Bytes).new(1)
    spawn read_blocking(stream, size, result)
    receive_with_timeout(result, timeout)
  end

  private def self.read_blocking(stream : IO, size : Int32, result : Channel(Bytes)) : Nil
    buffer = Bytes.new(size)
    offset = 0
    while offset < size
      count = stream.read(buffer[offset, size - offset])
      break if count <= 0
      offset += count
    end
    result.send(buffer[0, offset])
  rescue IO::Error
    result.send(Bytes.empty)
  end

  def self.payload(size : Int32, seed : Int32) : Bytes
    Bytes.new(size) { |index| ((index * 7 + seed) % 251).to_u8 }
  end

  # Echoes a stream until the peer closes it. Handed to `spawn` as a method so
  # the fiber gets a value, not a loop variable it shares with the next one.
  def self.echo(stream : KrikriAwsSsm::Smux::Stream) : Nil
    buffer = Bytes.new(4096)
    while (count = stream.read(buffer)) > 0
      stream.write(buffer[0, count])
    end
    stream.close
  rescue IO::Error
    # The peer or the mux closed mid-echo; nothing left to serve.
  end

  def self.serve_echo(server : KrikriAwsSsm::Smux::Mux) : Nil
    while stream = server.accept_stream
      spawn echo(stream)
    end
  end

  def self.transfer(client : KrikriAwsSsm::Smux::Mux, payload : Bytes,
                    results : Channel(Tuple(UInt32, Bool))) : Nil
    stream = client.open_stream
    stream.write(payload)
    echo = read_exactly(stream, payload.size)
    results.send({stream.id, echo == payload})
    stream.close
  rescue IO::Error
    results.send({0_u32, false})
  end

  def self.read_into(stream : KrikriAwsSsm::Smux::Stream, channel : Channel(Int32)) : Nil
    channel.send(stream.read(Bytes.new(16)))
  rescue IO::Error
    channel.send(-1)
  end

  # Signals on `done` once the write returns. A `Channel` because it is a
  # reference: an `Atomic` is a struct, so a helper would set a copy.
  def self.write_then_mark(stream : KrikriAwsSsm::Smux::Stream, payload : Bytes,
                           done : Channel(Nil)) : Nil
    stream.write(payload)
    select
    when done.send(nil)
    else
    end
  rescue IO::Error
  end

  # A non-consuming check, since `wait_until` may poll a `Channel` that has
  # nothing in it (never `empty?`: see the README's note on that).
  def self.signalled?(channel : Channel(Nil)) : Bool
    select
    when channel.receive
      true
    else
      false
    end
  end

  # The next accepted stream, or a spec failure: every case that accepts waits
  # for a stream it just opened.
  def self.accept(server : KrikriAwsSsm::Smux::Mux,
                  timeout : Time::Span = 1.second) : KrikriAwsSsm::Smux::Stream
    server.accept_stream(timeout) || raise "expected the server to accept a stream"
  end

  # A transport that records every frame the mux writes, so a spec can pin
  # chunking and keepalive on the wire instead of inferring them. A mux writes
  # one whole frame per `write`, so the header is always at offset 0.
  class RecordingTransport < KrikriAwsSsm::Smux::Transport
    getter frames : Array(KrikriAwsSsm::Smux::Frame)

    def initialize
      @frames = [] of KrikriAwsSsm::Smux::Frame
      @mutex = Mutex.new
      @queue = KrikriAwsSsm::Smux::QueueTransport.new(->(sent : Bytes) { record(sent) })
    end

    def push(bytes : Bytes) : Nil
      @queue.push(bytes)
    end

    def push_frame(frame : KrikriAwsSsm::Smux::Frame) : Nil
      push(frame.encode)
    end

    def finish : Nil
      @queue.finish
    end

    def read(buffer : Bytes) : Int32
      @queue.read(buffer)
    end

    def write(bytes : Bytes) : Nil
      record(bytes)
    end

    def close : Nil
      @queue.close
    end

    def frames_for(stream_id : UInt32) : Array(KrikriAwsSsm::Smux::Frame)
      @mutex.synchronize { @frames.select { |frame| frame.stream_id == stream_id } }
    end

    private def record(bytes : Bytes) : Nil
      command = KrikriAwsSsm::Smux::Command.from_value?(bytes[1])
      raise "unexpected smux command #{bytes[1]} in the recorded frame" unless command
      stream_id = IO::ByteFormat::LittleEndian.decode(UInt32, bytes[4, 4])
      length = IO::ByteFormat::LittleEndian.decode(UInt16, bytes[2, 2]).to_i32
      frame = KrikriAwsSsm::Smux::Frame.new(command, stream_id, bytes[8, length].dup)
      @mutex.synchronize { @frames << frame }
    end
  end
end

describe KrikriAwsSsm::Smux::Mux do
  it "round-trips several concurrent streams over a byte pipe" do
    client, server = SmuxSpecData.pair
    spawn SmuxSpecData.serve_echo(server)
    begin
      results = Channel(Tuple(UInt32, Bool)).new(4)
      sizes = [1_024, 9_000, 40_000, 130_000]
      sizes.each_with_index do |size, index|
        spawn SmuxSpecData.transfer(client, SmuxSpecData.payload(size, index), results)
      end
      4.times do
        stream_id, matched = receive_with_timeout(results)
        assert matched, "stream #{stream_id} did not echo its payload"
      end
      assert wait_until { client.streams_open.zero? }
      assert_equal 0, client.connect_errors
    ensure
      client.close
      server.close
    end
  end

  it "numbers a client's streams from 3 upwards in steps of 2, like the reference" do
    client, server = SmuxSpecData.pair
    begin
      # `smux` seeds a client's counter at 1 and adds 2 before using it.
      assert_equal [3_u32, 5_u32, 7_u32], Array.new(3) { client.open_stream.id }
      accepted = Array.new(3) { server.accept_stream(1.second) }.compact
      assert_equal [3_u32, 5_u32, 7_u32], accepted.map(&.id)
    ensure
      client.close
      server.close
    end
  end

  it "numbers a server's own streams from 2 upwards" do
    client, server = SmuxSpecData.pair
    begin
      stream = server.open_stream
      assert_equal 2_u32, stream.id
      # A server-initiated stream is legitimate: the client accepts even ids
      # and opens odd ones.
      accepted = client.accept_stream(1.second)
      assert_equal 2_u32, accepted.try(&.id)
    ensure
      client.close
      server.close
    end
  end

  it "splits a write into max_frame_size frames" do
    transport = SmuxSpecData::RecordingTransport.new
    mux = KrikriAwsSsm::Smux::Mux.new(transport, role: KrikriAwsSsm::Smux::Role::Client,
      config: KrikriAwsSsm::Smux::Config.new(max_frame_size: 1024))
    begin
      stream = mux.open_stream
      payload = SmuxSpecData.payload(3000, 3)
      stream.write(payload)
      pushes = transport.frames_for(stream.id).select(&.command.psh?)
      assert_equal 3, pushes.size
      assert pushes.all? { |frame| frame.payload.size <= 1024 }
      assert_equal payload, pushes.map(&.payload).reduce(Bytes.empty) { |all, part| all + part }
    ensure
      mux.close
    end
  end

  it "reassembles a write split into several frames" do
    config = KrikriAwsSsm::Smux::Config.new(max_frame_size: 1024)
    client, server = SmuxSpecData.pair(config)
    begin
      payload = SmuxSpecData.payload(3000, 4)
      stream = client.open_stream
      stream.write(payload)
      accepted = SmuxSpecData.accept(server)
      assert_equal payload, SmuxSpecData.read_exactly(accepted, payload.size)
    ensure
      client.close
      server.close
    end
  end

  it "returns 0 from a read once the peer sends FIN" do
    client, server = SmuxSpecData.pair
    begin
      stream = client.open_stream
      accepted = SmuxSpecData.accept(server)
      accepted.write("bye".to_slice)
      accepted.close
      assert_equal "bye".to_slice, SmuxSpecData.read_exactly(stream, 3)
      assert wait_until { stream.fin? }
      assert_equal 0, stream.read(Bytes.new(16))
    ensure
      client.close
      server.close
    end
  end

  it "closes every stream and unblocks a reader when the mux goes away" do
    client, server = SmuxSpecData.pair
    begin
      stream = client.open_stream
      server.accept_stream(1.second)
      assert_equal 1, client.streams_open
      reading = Channel(Int32).new(1)
      spawn SmuxSpecData.read_into(stream, reading)
      sleep 50.milliseconds
      client.close
      assert_equal 0, receive_with_timeout(reading)
      assert_equal 0, client.streams_open
    ensure
      server.close
    end
  end

  it "stops the reader when a consumer falls behind the receive budget" do
    # A 1 KiB session budget against an 8-frame write: the server's reader must
    # stop pulling frames until the stream is read.
    client, server = SmuxSpecData.pair(
      server_config: KrikriAwsSsm::Smux::Config.new(receive_buffer: 1024_i64))
    begin
      stream = client.open_stream
      accepted = SmuxSpecData.accept(server)
      payload = SmuxSpecData.payload(200 * 1024, 5)
      done = Channel(Nil).new(1)
      spawn SmuxSpecData.write_then_mark(stream, payload, done)
      # The pipe fills up once the budget is gone and the reader stalls.
      refute wait_until(300.milliseconds) { SmuxSpecData.signalled?(done) },
        "the writer should be blocked while the budget is exhausted"
      received = SmuxSpecData.read_exactly(accepted, payload.size)
      assert_equal payload.size, received.size
      assert_equal payload, received
      assert wait_until(5.seconds) { SmuxSpecData.signalled?(done) }
    ensure
      client.close
      server.close
    end
  end

  it "sends NOP keepalives and closes a session that hears nothing back" do
    transport = SmuxSpecData::RecordingTransport.new
    mux = KrikriAwsSsm::Smux::Mux.new(transport, role: KrikriAwsSsm::Smux::Role::Client,
      config: KrikriAwsSsm::Smux::Config.new(
        keepalive_interval: 20.milliseconds, keepalive_timeout: 80.milliseconds))
    begin
      assert wait_until(2.seconds) { transport.frames.any?(&.command.nop?) }
      assert wait_until(2.seconds) { mux.closed? }
      assert_includes mux.error.try(&.message).to_s, "keepalive"
    ensure
      mux.close
    end
  end

  it "keeps a session with keepalive while the peer answers" do
    transport = SmuxSpecData::RecordingTransport.new
    mux = KrikriAwsSsm::Smux::Mux.new(transport, role: KrikriAwsSsm::Smux::Role::Client,
      config: KrikriAwsSsm::Smux::Config.new(
        keepalive_interval: 50.milliseconds, keepalive_timeout: 1.second))
    begin
      # Inbound traffic of any kind - here the peer's own NOP - is activity, so
      # the timeout never fires. Driven from this fiber so the pacing cannot be
      # delayed by a starved background fiber under `--parallel`.
      6.times do
        sleep 100.milliseconds
        transport.push_frame(KrikriAwsSsm::Smux::Frame.new(KrikriAwsSsm::Smux::Command::Nop, 0_u32))
      end
      refute mux.closed?
      assert transport.frames.any?(&.command.nop?)
    ensure
      mux.close
    end
  end

  it "refuses a hostile SYN on a stream id this side allocates" do
    transport = SmuxSpecData::RecordingTransport.new
    mux = KrikriAwsSsm::Smux::Mux.new(transport, role: KrikriAwsSsm::Smux::Role::Client)
    begin
      # 7 is odd, so it belongs to the client role: a server SYN on it would
      # collide with the next stream this side opens.
      transport.push_frame(KrikriAwsSsm::Smux::Frame.new(KrikriAwsSsm::Smux::Command::Syn, 7_u32))
      assert wait_until { mux.closed? }
      error = mux.error
      assert_instance_of KrikriAwsSsm::ProtocolError, error
      assert_includes error.as(KrikriAwsSsm::ProtocolError).message.to_s, "allocates"
    ensure
      mux.close
    end
  end

  it "refuses an oversized length from the header alone" do
    transport = SmuxSpecData::RecordingTransport.new
    mux = KrikriAwsSsm::Smux::Mux.new(transport, role: KrikriAwsSsm::Smux::Role::Client)
    begin
      # 40000 bytes claimed (0x9c40) with no payload behind them.
      transport.push(Bytes[1, 2, 0x40, 0x9c, 3, 0, 0, 0])
      assert wait_until { mux.closed? }
      error = mux.error
      assert_instance_of KrikriAwsSsm::ProtocolError, error
      assert_includes error.as(KrikriAwsSsm::ProtocolError).message.to_s, "exceeds"
    ensure
      mux.close
    end
  end

  it "discards payload for an unknown stream and stays usable" do
    transport = SmuxSpecData::RecordingTransport.new
    mux = KrikriAwsSsm::Smux::Mux.new(transport, role: KrikriAwsSsm::Smux::Role::Client)
    begin
      transport.push_frame(KrikriAwsSsm::Smux::Frame.new(
        KrikriAwsSsm::Smux::Command::Psh, 42_u32, "stray".to_slice))
      transport.push_frame(KrikriAwsSsm::Smux::Frame.new(
        KrikriAwsSsm::Smux::Command::Fin, 42_u32))
      sleep 100.milliseconds
      refute mux.closed?
      assert_nil mux.error
    ensure
      mux.close
    end
  end

  it "ignores a duplicate SYN instead of accepting the stream twice" do
    transport = SmuxSpecData::RecordingTransport.new
    mux = KrikriAwsSsm::Smux::Mux.new(transport, role: KrikriAwsSsm::Smux::Role::Server)
    begin
      syn = KrikriAwsSsm::Smux::Frame.new(KrikriAwsSsm::Smux::Command::Syn, 3_u32)
      transport.push_frame(syn)
      transport.push_frame(syn)
      assert wait_until { mux.streams_open == 1 }
      assert_equal 3_u32, mux.accept_stream(1.second).try(&.id)
      assert_nil mux.accept_stream(100.milliseconds)
      assert_equal 1, mux.streams_open
    ensure
      mux.close
    end
  end

  it "attributes an agent's failed-dial flag to the oldest silent stream" do
    transport = SmuxSpecData::RecordingTransport.new
    mux = KrikriAwsSsm::Smux::Mux.new(transport, role: KrikriAwsSsm::Smux::Role::Client)
    begin
      first = mux.open_stream
      second = mux.open_stream
      assert_equal first.id, mux.mark_connect_error.try(&.id)
      assert first.refused?
      refute second.refused?
      assert_equal 1, mux.connect_errors
    ensure
      mux.close
    end
  end

  it "does not attribute a failed-dial flag to a stream that already delivered data" do
    transport = SmuxSpecData::RecordingTransport.new
    mux = KrikriAwsSsm::Smux::Mux.new(transport, role: KrikriAwsSsm::Smux::Role::Client)
    begin
      first = mux.open_stream
      transport.push_frame(KrikriAwsSsm::Smux::Frame.new(
        KrikriAwsSsm::Smux::Command::Psh, first.id, "hi".to_slice))
      second = mux.open_stream
      assert wait_until { first.received_bytes == 2 }
      assert_equal second.id, mux.mark_connect_error.try(&.id)
      refute first.refused?
      assert_equal 1, mux.connect_errors
    ensure
      mux.close
    end
  end

  it "refuses an unparseable configuration" do
    assert_raises(KrikriAwsSsm::ConfigurationError) do
      KrikriAwsSsm::Smux::Config.new(max_frame_size: 0)
    end
    assert_raises(KrikriAwsSsm::ConfigurationError) do
      KrikriAwsSsm::Smux::Config.new(max_frame_size: 65_536)
    end
    assert_raises(KrikriAwsSsm::ConfigurationError) do
      KrikriAwsSsm::Smux::Config.new(keepalive_interval: 50.milliseconds,
        keepalive_timeout: 10.milliseconds)
    end
  end
end
