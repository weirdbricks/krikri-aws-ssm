require "./spec_helper"

module SmuxFrameSpecData
  # A transport that hands a fixed byte string to the reader and then ends the
  # stream, so every decoder case is a byte literal rather than an encoder
  # round trip.
  def self.source(bytes : Bytes) : KrikriAwsSsm::Smux::QueueTransport
    transport = KrikriAwsSsm::Smux::QueueTransport.new(->(_sent : Bytes) { nil })
    transport.push(bytes) unless bytes.empty?
    transport.finish
    transport
  end

  def self.reader(bytes : Bytes,
                  max_frame_size : Int32 = KrikriAwsSsm::Smux::Protocol::MAX_FRAME_SIZE) : KrikriAwsSsm::Smux::Reader
    KrikriAwsSsm::Smux::Reader.new(source(bytes), max_frame_size)
  end

  def self.bytes(*values : Int32) : Bytes
    Bytes.new(values.size) { |index| values[index].to_u8! }
  end

  # The next frame, or a spec failure: a decoding case that produced nothing is
  # a broken expectation, not a nil to thread through.
  def self.next_frame(reader : KrikriAwsSsm::Smux::Reader) : KrikriAwsSsm::Smux::Frame
    reader.next_frame || raise "expected a frame from the reader"
  end
end

describe KrikriAwsSsm::Smux::Frame do
  it "encodes SYN exactly as the version-1 header layout" do
    frame = KrikriAwsSsm::Smux::Frame.new(KrikriAwsSsm::Smux::Command::Syn, 3_u32)
    # version, command, 16-bit length (little-endian), 32-bit stream id
    # (little-endian): `smux` v1.5.15 `session.go` OpenStream with a client
    # counter seeded at 1 and advanced by 2.
    assert_equal "0100000003000000", frame.encode.hexstring
  end

  it "encodes FIN with an all-zero length and the stream id last" do
    frame = KrikriAwsSsm::Smux::Frame.new(KrikriAwsSsm::Smux::Command::Fin, 9_u32)
    assert_equal "0101000009000000", frame.encode.hexstring
  end

  it "encodes NOP on stream 0" do
    frame = KrikriAwsSsm::Smux::Frame.new(KrikriAwsSsm::Smux::Command::Nop, 0_u32)
    assert_equal "0103000000000000", frame.encode.hexstring
  end

  it "encodes a PSH payload after the header" do
    frame = KrikriAwsSsm::Smux::Frame.new(KrikriAwsSsm::Smux::Command::Psh, 3_u32, "hi".to_slice)
    assert_equal "01020200030000006869", frame.encode.hexstring
  end

  it "writes the length little-endian and the stream id little-endian" do
    payload = Bytes.new(300) { 7_u8 }
    frame = KrikriAwsSsm::Smux::Frame.new(KrikriAwsSsm::Smux::Command::Psh, 0x01020304_u32, payload)
    header = frame.encode[0, 8].hexstring
    # 300 = 0x012C, so the length bytes are 2c 01; the stream id 0x01020304
    # is 04 03 02 01.
    assert_equal "01022c0104030201", header
  end

  it "refuses a payload on a control frame" do
    frame = KrikriAwsSsm::Smux::Frame.new(KrikriAwsSsm::Smux::Command::Syn, 3_u32, "x".to_slice)
    error = assert_raises(KrikriAwsSsm::ProtocolError) { frame.encode }
    assert_includes error.message.to_s, "must not carry"
  end

  it "refuses a payload the 16-bit length field cannot express" do
    frame = KrikriAwsSsm::Smux::Frame.new(KrikriAwsSsm::Smux::Command::Psh, 3_u32,
      Bytes.new(65_536))
    error = assert_raises(KrikriAwsSsm::ProtocolError) { frame.encode }
    assert_includes error.message.to_s, "16-bit"
  end
end

describe KrikriAwsSsm::Smux::Reader do
  it "decodes every command of the version-1 set" do
    stream = SmuxFrameSpecData.source(
      SmuxFrameSpecData.bytes(1, 0, 0, 0, 3, 0, 0, 0) +
      SmuxFrameSpecData.bytes(1, 2, 2, 0, 3, 0, 0, 0, 0x68, 0x69) +
      SmuxFrameSpecData.bytes(1, 1, 0, 0, 3, 0, 0, 0) +
      SmuxFrameSpecData.bytes(1, 3, 0, 0, 0, 0, 0, 0))
    reader = KrikriAwsSsm::Smux::Reader.new(stream)

    syn = SmuxFrameSpecData.next_frame(reader)
    assert_equal KrikriAwsSsm::Smux::Command::Syn, syn.command
    assert_equal 3_u32, syn.stream_id
    assert_equal 0, syn.length

    psh = SmuxFrameSpecData.next_frame(reader)
    assert_equal KrikriAwsSsm::Smux::Command::Psh, psh.command
    assert_equal "hi".to_slice, psh.payload

    fin = SmuxFrameSpecData.next_frame(reader)
    assert_equal KrikriAwsSsm::Smux::Command::Fin, fin.command

    nop = SmuxFrameSpecData.next_frame(reader)
    assert_equal KrikriAwsSsm::Smux::Command::Nop, nop.command
    assert_equal 0_u32, nop.stream_id

    assert_nil reader.next_frame
  end

  it "reassembles a frame split across transport reads" do
    frame = KrikriAwsSsm::Smux::Frame.new(KrikriAwsSsm::Smux::Command::Psh, 5_u32, "0123456789".to_slice)
    encoded = frame.encode
    stream = KrikriAwsSsm::Smux::QueueTransport.new(->(_sent : Bytes) { nil })
    encoded.each { |byte| stream.push(Bytes[byte]) }
    stream.finish
    reader = KrikriAwsSsm::Smux::Reader.new(stream)
    decoded = SmuxFrameSpecData.next_frame(reader)
    assert_equal frame.payload, decoded.payload
    assert_nil reader.next_frame
  end

  it "returns nil at a clean end of stream" do
    assert_nil SmuxFrameSpecData.reader(Bytes.empty).next_frame
  end

  it "refuses a frame from another protocol version" do
    # `cmdUPD` and the 8-byte update payload belong to version 2; a version-1
    # session must not read one as if it were a frame.
    error = assert_raises(KrikriAwsSsm::ProtocolError) do
      SmuxFrameSpecData.reader(SmuxFrameSpecData.bytes(2, 0, 0, 0, 3, 0, 0, 0)).next_frame
    end
    assert_includes error.message.to_s, "version 2"
  end

  it "refuses the version-2 window update command" do
    error = assert_raises(KrikriAwsSsm::ProtocolError) do
      SmuxFrameSpecData.reader(
        SmuxFrameSpecData.bytes(1, 4, 8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)).next_frame
    end
    assert_includes error.message.to_s, "unknown smux command 4"
  end

  it "refuses an unknown command" do
    error = assert_raises(KrikriAwsSsm::ProtocolError) do
      SmuxFrameSpecData.reader(SmuxFrameSpecData.bytes(1, 9, 0, 0, 3, 0, 0, 0)).next_frame
    end
    assert_includes error.message.to_s, "unknown smux command 9"
  end

  it "refuses control frames that carry a payload" do
    # These bytes would otherwise sit in the stream and be read as the next
    # frame's header.
    [
      SmuxFrameSpecData.bytes(1, 0, 1, 0, 3, 0, 0, 0, 0xff),
      SmuxFrameSpecData.bytes(1, 1, 1, 0, 3, 0, 0, 0, 0xff),
      SmuxFrameSpecData.bytes(1, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    ].each do |bytes|
      assert_raises(KrikriAwsSsm::ProtocolError) { SmuxFrameSpecData.reader(bytes).next_frame }
    end
  end

  it "refuses a NOP that names a stream" do
    error = assert_raises(KrikriAwsSsm::ProtocolError) do
      SmuxFrameSpecData.reader(SmuxFrameSpecData.bytes(1, 3, 0, 0, 7, 0, 0, 0)).next_frame
    end
    assert_includes error.message.to_s, "expected 0"
  end

  it "refuses a stream frame on stream 0" do
    error = assert_raises(KrikriAwsSsm::ProtocolError) do
      SmuxFrameSpecData.reader(SmuxFrameSpecData.bytes(1, 2, 0, 0, 0, 0, 0, 0)).next_frame
    end
    assert_includes error.message.to_s, "stream 0"
  end

  it "refuses an oversized payload from the header alone" do
    # 32769 bytes claimed: refused before the reader waits for a payload the
    # peer never has to send.
    bytes = SmuxFrameSpecData.bytes(1, 2, 0x01, 0x80, 3, 0, 0, 0)
    error = assert_raises(KrikriAwsSsm::ProtocolError) do
      SmuxFrameSpecData.reader(bytes).next_frame
    end
    assert_includes error.message.to_s, "exceeds the 32768-byte maximum"
  end

  it "honours a smaller configured maximum" do
    # 512 bytes claimed, little-endian: 00 02.
    frame = SmuxFrameSpecData.bytes(1, 2, 0x00, 0x02, 3, 0, 0, 0)
    error = assert_raises(KrikriAwsSsm::ProtocolError) do
      SmuxFrameSpecData.reader(frame, max_frame_size: 256).next_frame
    end
    assert_includes error.message.to_s, "exceeds the 256-byte maximum"
  end

  it "refuses a stream cut inside a header" do
    error = assert_raises(KrikriAwsSsm::ProtocolError) do
      SmuxFrameSpecData.reader(SmuxFrameSpecData.bytes(1, 2, 0)).next_frame
    end
    assert_includes error.message.to_s, "inside a header"
  end

  it "refuses a stream cut inside a payload" do
    error = assert_raises(KrikriAwsSsm::ProtocolError) do
      SmuxFrameSpecData.reader(
        SmuxFrameSpecData.bytes(1, 2, 10, 0, 3, 0, 0, 0, 1, 2, 3, 4)).next_frame
    end
    assert_includes error.message.to_s, "inside a 10-byte Psh frame"
  end
end
