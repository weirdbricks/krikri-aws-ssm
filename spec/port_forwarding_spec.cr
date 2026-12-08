require "./spec_helper"

module PortForwardingSpecData
  CREDS = KrikriAwsSsm::Credentials.new("AKIDEXAMPLE", "secretEXAMPLEKEY", "session-token")
  # What the service relays to the agent for an
  # `AWS-StartPortForwardingSession` document: the document's parameters plus
  # the `LocalPortForwarding` type it injects.
  PORT_PROPERTIES = %({"portNumber":"873","localPortNumber":"0","type":"LocalPortForwarding"})

  def self.agent_options(refused : Array(Int32) = [] of Int32) : KrikriAwsSsm::Testing::FakeAgent::Options
    options = KrikriAwsSsm::Testing::FakeAgent::Options.new
    options.shell = nil
    options.session_type = KrikriAwsSsm::SessionType::PORT
    options.session_properties = PORT_PROPERTIES
    options.refused_streams = refused.to_set
    options
  end

  def self.gateway(refused : Array(Int32) = [] of Int32) : KrikriAwsSsm::Testing::FakeGateway
    KrikriAwsSsm::Testing::FakeGateway.new(CREDS, agent_options(refused))
  end

  def self.settings(gateway : KrikriAwsSsm::Testing::FakeGateway,
                    remote_port : Int32 = 873) : KrikriAwsSsm::PortForwardingSettings
    KrikriAwsSsm::PortForwardingSettings.new("i-0123456789", remote_port,
      endpoint_url: gateway.url, allow_insecure_endpoint: true,
      credentials: CREDS, connect_timeout: 5.seconds, idle_timeout: 5.seconds)
  end

  def self.payload(size : Int32, seed : Int32) : Bytes
    Bytes.new(size) { |index| ((index * 11 + seed) % 251).to_u8 }
  end

  # Reads exactly `size` bytes, stopping early only at EOF. The blocking read
  # runs on its own fiber so a stalled stream fails the spec instead of hanging
  # the suite.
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

  def self.round_trip(stream : KrikriAwsSsm::Smux::Stream, payload : Bytes,
                      results : Channel(Tuple(UInt32, Bool))) : Nil
    stream.write(payload)
    results.send({stream.id, read_exactly(stream, payload.size) == payload})
    stream.close
  rescue IO::Error
    results.send({0_u32, false})
  end
end

describe KrikriAwsSsm::PortForwardingSession do
  it "starts the AWS-StartPortForwardingSession document with its two parameters" do
    gateway = PortForwardingSpecData.gateway
    session = KrikriAwsSsm::PortForwardingSession.open(PortForwardingSpecData.settings(gateway))
    begin
      request = receive_with_timeout(gateway.control_requests)
      assert_equal "AmazonSSM.StartSession", request.headers["X-Amz-Target"]?
      body = JSON.parse(request.body.to_s)
      assert_equal "AWS-StartPortForwardingSession", body["DocumentName"].as_s
      parameters = body["Parameters"].as_h
      assert_equal ["873"], parameters["portNumber"].as_a.map(&.as_s)
      assert_equal ["0"], parameters["localPortNumber"].as_a.map(&.as_s)
      # `type` is not a document parameter: the service injects it into the
      # agent's properties, and a document rejects a parameter it does not
      # declare.
      refute parameters.has_key?("type")
    ensure
      session.terminate
      gateway.close
    end
  end

  it "forwards a byte stream over one stream and reads the echo" do
    gateway = PortForwardingSpecData.gateway
    session = KrikriAwsSsm::PortForwardingSession.open(PortForwardingSpecData.settings(gateway))
    begin
      payload = PortForwardingSpecData.payload(4_000, 1)
      stream = session.open_stream
      stream.write(payload)
      assert_equal payload, PortForwardingSpecData.read_exactly(stream, payload.size)
      stream.close
      assert wait_until { session.mux.streams_open.zero? }
    ensure
      session.terminate
      gateway.close
    end
  end

  it "carries several concurrent streams over one session" do
    gateway = PortForwardingSpecData.gateway
    session = KrikriAwsSsm::PortForwardingSession.open(PortForwardingSpecData.settings(gateway))
    begin
      results = Channel(Tuple(UInt32, Bool)).new(3)
      sizes = [512, 20_000, 64_000]
      sizes.each_with_index do |size, index|
        spawn PortForwardingSpecData.round_trip(session.open_stream,
          PortForwardingSpecData.payload(size, index), results)
      end
      3.times do
        stream_id, matched = receive_with_timeout(results)
        assert matched, "stream #{stream_id} did not echo its payload"
      end
    ensure
      session.terminate
      gateway.close
    end
  end

  it "reports a destination port the agent could not dial" do
    # The fake agent refuses the second stream it accepts, which is what the
    # real agent does when the dial fails: a ConnectToPortError flag, then FIN.
    gateway = PortForwardingSpecData.gateway(refused: [2])
    session = KrikriAwsSsm::PortForwardingSession.open(PortForwardingSpecData.settings(gateway))
    begin
      working = session.open_stream
      hit = PortForwardingSpecData.payload(64, 7)
      working.write(hit)
      assert_equal hit, PortForwardingSpecData.read_exactly(working, hit.size)
      working.close

      refused = session.open_stream
      assert wait_until { refused.refused? }
      assert_equal 1, session.connect_errors
      # A refused stream ends without ever delivering a byte.
      assert_equal 0, refused.read(Bytes.new(16))
      refused.close
    ensure
      session.terminate
      gateway.close
    end
  end

  it "advertises a client version the agent multiplexes, and turns keepalive off" do
    gateway = PortForwardingSpecData.gateway
    session = KrikriAwsSsm::PortForwardingSession.open(PortForwardingSpecData.settings(gateway))
    begin
      agent = receive_with_timeout(gateway.agents)
      response = receive_with_timeout(agent.handshake_responses)
      # The agent decides between the single-connection port session and the
      # multiplexed one by comparing this to 1.1.70, and turns its smux
      # keepalive off above 1.2.331.0.
      assert_equal KrikriAwsSsm::PortForwardingSettings::DEFAULT_CLIENT_VERSION,
        response.client_version
      assert KrikriAwsSsm::PortForwarding::Version.mux_supported?(response.client_version)
      assert KrikriAwsSsm::PortForwarding::Version.keepalive_disabled_for_client?(response.client_version)
      assert_equal "3.3.3572.0", session.agent_version
      assert KrikriAwsSsm::PortForwarding::Version.keepalive_disabled?(session.agent_version)
    ensure
      session.terminate
      gateway.close
    end
  end

  it "records the agent's session properties" do
    gateway = PortForwardingSpecData.gateway
    session = KrikriAwsSsm::PortForwardingSession.open(PortForwardingSpecData.settings(gateway))
    begin
      properties = session.ssm.session_properties
      assert_equal "873", properties.try(&.["portNumber"]?).try(&.as_s)
      assert_equal "LocalPortForwarding", properties.try(&.["type"]?).try(&.as_s)
      assert_equal KrikriAwsSsm::SessionType::PORT, session.ssm.session_type
    ensure
      session.terminate
      gateway.close
    end
  end

  it "refuses a session the agent did not negotiate as a port session" do
    gateway = KrikriAwsSsm::Testing::FakeGateway.new(PortForwardingSpecData::CREDS,
      PortForwardingSpecData.agent_options)
    gateway.agent_options.session_type = KrikriAwsSsm::SessionType::STANDARD_STREAM
    begin
      error = assert_raises(KrikriAwsSsm::HandshakeFailed) do
        KrikriAwsSsm::PortForwardingSession.open(PortForwardingSpecData.settings(gateway))
      end
      assert_includes error.message.to_s, "Standard_Stream"
      # The refused session is terminated rather than left active.
      receive_with_timeout(gateway.terminated_sessions)
    ensure
      gateway.close
    end
  end

  it "terminates the session and closes its streams" do
    gateway = PortForwardingSpecData.gateway
    session = KrikriAwsSsm::PortForwardingSession.open(PortForwardingSpecData.settings(gateway))
    begin
      stream = session.open_stream
      stream.write("hi".to_slice)
      PortForwardingSpecData.read_exactly(stream, 2)
      session.terminate
      assert session.closed?
      assert wait_until { session.mux.closed? }
      refute_nil session.close_reason
      receive_with_timeout(gateway.terminated_sessions)
    ensure
      gateway.close
    end
  end

  it "redacts the inner session's stream URL and token from inspect" do
    gateway = PortForwardingSpecData.gateway
    session = KrikriAwsSsm::PortForwardingSession.open(PortForwardingSpecData.settings(gateway))
    begin
      text = session.inspect
      assert_includes text, "port 873"
      refute_includes text, "X-Amz-Signature"
      refute_includes text, "fake-token"
    ensure
      session.terminate
      gateway.close
    end
  end
end

describe KrikriAwsSsm::PortForwardingSettings do
  it "builds the document and its parameters" do
    settings = KrikriAwsSsm::PortForwardingSettings.new("i-0123456789", 873, 50_000)
    assert_equal "AWS-StartPortForwardingSession", KrikriAwsSsm::PortForwardingSettings::DOCUMENT
    assert_equal "AWS-StartPortForwardingSession", settings.ssm.document
    assert_equal({"portNumber" => ["873"], "localPortNumber" => ["50000"]}, settings.parameters)
    assert_equal settings.parameters, settings.ssm.parameters
    assert_equal 873, settings.remote_port
  end

  it "defaults the client version to one the agent multiplexes" do
    settings = KrikriAwsSsm::PortForwardingSettings.new("i-0123456789", 22)
    assert_equal KrikriAwsSsm::PortForwardingSettings::DEFAULT_CLIENT_VERSION,
      settings.ssm.client_version
    assert KrikriAwsSsm::PortForwarding::Version.mux_supported?(settings.ssm.client_version)
  end

  it "refuses a client version the agent would not multiplex" do
    error = assert_raises(KrikriAwsSsm::ConfigurationError) do
      KrikriAwsSsm::PortForwardingSettings.new("i-0123456789", 22, client_version: "1.0.0")
    end
    assert_includes error.message.to_s, "1.1.70"
  end

  it "refuses ports outside the 0-65535 range" do
    assert_raises(KrikriAwsSsm::ConfigurationError) do
      KrikriAwsSsm::PortForwardingSettings.new("i-0123456789", 0)
    end
    assert_raises(KrikriAwsSsm::ConfigurationError) do
      KrikriAwsSsm::PortForwardingSettings.new("i-0123456789", 65_536)
    end
    assert_raises(KrikriAwsSsm::ConfigurationError) do
      KrikriAwsSsm::PortForwardingSettings.new("i-0123456789", 22, -1)
    end
  end

  it "compares dotted versions the way the reference gates do" do
    version = KrikriAwsSsm::PortForwarding::Version
    assert_equal 1, version.compare("3.3.0.0", "3.1.1511.0")
    assert_equal(-1, version.compare("3.0.196.0", "3.1.1511.0"))
    assert_equal 0, version.compare("3.1.1511", "3.1.1511.0")
    assert_nil version.compare("", "1.0")
    assert_nil version.compare("3.3.x", "3.1")
    # Strictly greater: the gate is off at the boundary, as in the reference.
    refute version.keepalive_disabled?("3.1.1511.0")
    assert version.keepalive_disabled?("3.1.1512.0")
    refute version.keepalive_disabled?(nil)
    refute version.mux_supported?("1.1.70")
    assert version.mux_supported?("1.1.71")
    refute version.mux_supported?("not-a-version")
  end
end
