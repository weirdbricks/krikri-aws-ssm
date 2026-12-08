require "json"
require "./credentials"
require "./errors"
require "./payload"
require "./reliability"
require "./session"
require "./settings"
require "./smux"

module KrikriAwsSsm
  # The pieces of port forwarding that are this shard's rather than smux's: the
  # data-channel transport the mux frames over, and the version gates AWS
  # applies to the session type.
  module PortForwarding
    # The agent-version and client-version gates AWS applies to a port session,
    # pinned from the reference implementations:
    #
    # - the agent multiplexes a port session only for clients newer than
    #   `muxSupportedClientVersion` (`agent/session/plugins/port/port.go`), and
    #   turns smux keepalive off for clients newer than
    #   `muxKeepAliveDisabledAfterThisClientVersion`;
    # - the plugin turns its smux keepalive off for agents newer than
    #   `TCPMultiplexingWithSmuxKeepAliveDisabledAfterThisAgentVersion`
    #   (`src/version/versionvalidator.go`).
    #
    # Keepalive matters because a smux NOP is data-channel traffic: it defeats
    # the Session Manager idle timeout the service uses to reclaim abandoned
    # sessions.
    module Version
      extend self

      MUX_SUPPORTED_AFTER_CLIENT      = "1.1.70"
      KEEPALIVE_DISABLED_AFTER_CLIENT = "1.2.331.0"
      KEEPALIVE_DISABLED_AFTER_AGENT  = "3.1.1511.0"

      # Dotted-numeric comparison: each component is an integer and a missing
      # one counts as 0, so `3.1.1511` equals `3.1.1511.0`. Returns nil when
      # either side is not dotted numbers; the reference treats an unparseable
      # version as "does not support the feature", so callers fall back to the
      # conservative branch.
      def compare(left : String, right : String) : Int32?
        left_parts = numeric_parts(left)
        right_parts = numeric_parts(right)
        if left_parts && right_parts
          count = Math.max(left_parts.size, right_parts.size)
          count.times do |index|
            a = left_parts[index]? || 0
            b = right_parts[index]? || 0
            return 1 if a > b
            return -1 if a < b
          end
          0
        end
      end

      # Every component must be an integer, as in the reference parser: a
      # version with one garbage component is unparseable, not partly numeric.
      private def numeric_parts(version : String) : Array(Int32)?
        parts = version.split('.')
        return if parts.empty? || parts.any?(&.empty?)
        numbers = [] of Int32
        parts.each do |part|
          number = part.to_i?
          return unless number
          numbers << number
        end
        numbers
      end

      # True when a client version is new enough for the agent to multiplex the
      # session at all. An unparseable version is not supported, as in the
      # reference.
      def mux_supported?(client_version : String) : Bool
        (compare(client_version, MUX_SUPPORTED_AFTER_CLIENT) || -1) > 0
      end

      # True when the agent disabled its smux keepalive for this client.
      def keepalive_disabled_for_client?(client_version : String) : Bool
        (compare(client_version, KEEPALIVE_DISABLED_AFTER_CLIENT) || -1) > 0
      end

      # True when the plugin disables smux keepalive for this agent version. A
      # handshake that named no version keeps the reference default, which is
      # keepalive on.
      def keepalive_disabled?(agent_version : String?) : Bool
        return false unless version = agent_version
        (compare(version, KEEPALIVE_DISABLED_AFTER_AGENT) || -1) > 0
      end
    end

    # A `Smux::Transport` over a session's data channel.
    #
    # Inbound `output_stream_data` payloads are the peer's frame bytes and
    # outbound frames go back as `input_stream_data`, so `Smux` never has to
    # know how the bytes travel. `read` must be called from one fiber (the mux
    # reader); `write` is serialized by the mux.
    class Transport < Smux::Transport
      def initialize(@session : Session)
        @closed = false
        @leftover = Bytes.empty
      end

      def read(buffer : Bytes) : Int32
        return 0 if @closed
        unless @leftover.empty?
          count = Math.min(@leftover.size, buffer.size)
          @leftover[0, count].copy_to(buffer)
          @leftover = @leftover[count, @leftover.size - count]
          return count
        end
        output = @session.read?
        # nil means the session closed and drained; the mux then sees a clean
        # end of the transport.
        return 0 unless output
        bytes = output.bytes
        if bytes.size > buffer.size
          bytes[0, buffer.size].copy_to(buffer)
          @leftover = bytes[buffer.size, bytes.size - buffer.size]
          return buffer.size
        end
        bytes.copy_to(buffer)
        bytes.size
      end

      # `write_raw`, not `write`: the reference plugin's lone-LF terminal
      # rewrite must not touch frame bytes.
      def write(bytes : Bytes) : Nil
        @session.write_raw(bytes)
      end

      def close : Nil
        # The session's own lifecycle closes the channel; this only stops the
        # mux from pulling more of its output.
        @closed = true
      end
    end
  end

  # Settings for an `AWS-StartPortForwardingSession` session.
  #
  # `remote_port` is the port the agent dials on the target and `local_port` is
  # the port to record for the caller; both are document parameters, so they
  # travel in `StartSession` (see `#parameters`). The smux tunables are this
  # shard's, not part of the AWS document.
  class PortForwardingSettings
    DOCUMENT = "AWS-StartPortForwardingSession"
    # The agent multiplexes the session only for clients above 1.1.70 and turns
    # smux keepalive off above 1.2.331.0. This shard's byte-stream default
    # ("1.0.0") would get the agent's single-connection port session instead of
    # the multiplexed one, so the port API defaults to the version the AWS CLI
    # ships (its `RECOMMENDED_MINIMUM_PLUGIN_VERSION`).
    DEFAULT_CLIENT_VERSION = "1.2.764.0"
    # 0 records an ephemeral local port, which is what a library consumer
    # wants: it binds its own listener and only needs the target port.
    DEFAULT_LOCAL_PORT = 0
    # The agent limits messages per second, not bytes, so frames carry 16 KiB
    # instead of the 1024-byte reference chunk (see "Bulk transfers" in
    # `docs/protocol.md`).
    DEFAULT_CHUNK_SIZE = 16_384
    MAX_PORT           = 65_535

    getter target : String
    getter remote_port : Int32
    getter local_port : Int32
    getter max_frame_size : Int32
    getter receive_buffer : Int64
    getter keepalive_interval : Time::Span
    getter keepalive_timeout : Time::Span
    # nil follows the reference: keepalive is off when the agent version says
    # so (`PortForwarding::Version.keepalive_disabled?`) and on otherwise.
    getter keepalive : Bool?
    # The underlying SSM settings: target, region, credentials, timers, the
    # document and its parameters.
    getter ssm : Settings

    def initialize(@target : String, @remote_port : Int32, @local_port : Int32 = DEFAULT_LOCAL_PORT,
                   *, region : String = Settings::DEFAULT_REGION, profile : String? = nil,
                   endpoint_url : String? = nil, kms_endpoint_url : String? = nil,
                   allow_insecure_endpoint : Bool = false, credentials : Credentials? = nil,
                   client_version : String = DEFAULT_CLIENT_VERSION,
                   chunk_size : Int32 = DEFAULT_CHUNK_SIZE,
                   connect_timeout : Time::Span = Settings::DEFAULT_TIMEOUT,
                   read_timeout : Time::Span = Settings::DEFAULT_TIMEOUT,
                   retries : Int32 = Settings::DEFAULT_RETRIES,
                   ping_interval : Time::Span = Settings::DEFAULT_PING_INTERVAL,
                   idle_timeout : Time::Span = Settings::DEFAULT_IDLE_TIMEOUT,
                   send_window_bytes : Int64 = Settings::DEFAULT_SEND_WINDOW_BYTES,
                   output_buffer_limit : Int64 = Settings::DEFAULT_OUTPUT_BUFFER_LIMIT,
                   min_retransmission_timeout : Time::Span = Reliability::MIN_RTO,
                   retransmit_on_deadline : Bool = false,
                   @max_frame_size : Int32 = Smux::Protocol::MAX_FRAME_SIZE,
                   @receive_buffer : Int64 = Smux::Protocol::RECEIVE_BUFFER.to_i64,
                   @keepalive : Bool? = nil,
                   @keepalive_interval : Time::Span = Smux::Protocol::KEEPALIVE_INTERVAL,
                   @keepalive_timeout : Time::Span = Smux::Protocol::KEEPALIVE_TIMEOUT)
      unless @remote_port > 0 && @remote_port <= MAX_PORT
        raise ConfigurationError.new("remote_port must be between 1 and #{MAX_PORT}")
      end
      unless @local_port >= 0 && @local_port <= MAX_PORT
        raise ConfigurationError.new("local_port must be between 0 and #{MAX_PORT}")
      end
      unless PortForwarding::Version.mux_supported?(client_version)
        raise ConfigurationError.new(
          "client_version #{client_version} is not multiplexed by the SSM agent; " \
          "it must be above #{PortForwarding::Version::MUX_SUPPORTED_AFTER_CLIENT}")
      end
      @ssm = Settings.new(@target, region: region, profile: profile,
        endpoint_url: endpoint_url, kms_endpoint_url: kms_endpoint_url,
        allow_insecure_endpoint: allow_insecure_endpoint,
        document: DOCUMENT, parameters: parameters,
        connect_timeout: connect_timeout, read_timeout: read_timeout,
        retries: retries, credentials: credentials, client_version: client_version,
        chunk_size: chunk_size, ping_interval: ping_interval,
        idle_timeout: idle_timeout, send_window_bytes: send_window_bytes,
        output_buffer_limit: output_buffer_limit,
        min_retransmission_timeout: min_retransmission_timeout,
        retransmit_on_deadline: retransmit_on_deadline)
    end

    # The document's parameters as `StartSession` takes them. `type`
    # (`LocalPortForwarding`) is not one of them: the service injects it into
    # the properties the agent receives, and a document rejects a parameter it
    # does not declare.
    def parameters : Hash(String, Array(String))
      {
        "portNumber"      => [@remote_port.to_s],
        "localPortNumber" => [@local_port.to_s],
      }
    end

    def to_s(io : IO) : Nil
      io << "PortForwardingSettings(" << @target << ", port " << @remote_port
      io << ", local port " << @local_port << ", region " << @ssm.region << ')'
    end

    def inspect(io : IO) : Nil
      to_s(io)
    end
  end

  # A Session Manager port-forwarding session.
  #
  # One SSM session carries an smux (protocol version 1) multiplexed byte pipe,
  # and each `open_stream` is one TCP connection the agent dials to the
  # document's port on the target. This is the role AWS's
  # `session-manager-plugin` plays (`MuxPortForwarding`); the agent is the smux
  # server.
  #
  # ```
  # settings = KrikriAwsSsm::PortForwardingSettings.new("i-0123456789", 873)
  # session = KrikriAwsSsm::PortForwardingSession.open(settings)
  # stream = session.open_stream
  # begin
  #   stream.write(request.to_slice)
  #   IO.copy(stream, response)
  # ensure
  #   stream.close
  #   session.terminate
  # end
  # ```
  class PortForwardingSession
    getter settings : PortForwardingSettings
    getter session_id : String
    # The byte-stream session underneath: its close reason, statistics and
    # errors are this session's too.
    getter ssm : Session

    @mux : Smux::Mux?

    def self.open(settings : PortForwardingSettings,
                  chain : CredentialChain = CredentialChain.default,
                  client : Client? = nil, kms : Kms? = nil) : PortForwardingSession
      client ||= Client.new(settings.ssm, chain)
      info = client.start_session
      new(settings, Session.new(settings.ssm, client, info, kms)).tap(&.connect)
    end

    def initialize(@settings : PortForwardingSettings, @ssm : Session)
      @session_id = @ssm.session_id
    end

    # The session holds the underlying byte-stream session, whose stream URL
    # and token the default `inspect` would print.
    def to_s(io : IO) : Nil
      io << "PortForwardingSession(" << @session_id << ", port " << @settings.remote_port << ')'
    end

    def inspect(io : IO) : Nil
      to_s(io)
    end

    # Opens the data channel, completes the handshake and starts the
    # multiplexer. Raises `HandshakeFailed` when the agent did not negotiate a
    # `Port` session: a shell session's output is not a frame stream, and
    # framing it would be worse than refusing.
    def connect : Nil
      @ssm.connect
      negotiated = @ssm.session_type
      unless negotiated == SessionType::PORT
        @ssm.terminate
        raise HandshakeFailed.new(
          "the agent negotiated session type #{negotiated || "none"} for a " \
          "port-forwarding document; #{SessionType::PORT} is required")
      end
      @ssm.on_flag do |flag|
        # The agent could not dial the destination. It closes the stream it
        # could not serve right after this flag (`port_mux.go`).
        @mux.try(&.mark_connect_error) if flag == PayloadTypeFlag::CONNECT_TO_PORT_ERROR
      end
      @mux = Smux::Mux.new(PortForwarding::Transport.new(@ssm),
        role: Smux::Role::Client, config: smux_config)
    end

    # The multiplexer. Available once `connect` ran.
    def mux : Smux::Mux
      @mux || raise Error.new("port-forwarding session is not connected")
    end

    # Opens one forwarded connection: a stream the agent accepts and dials the
    # document's port for on the target.
    def open_stream : Smux::Stream
      mux.open_stream
    end

    # How many times the agent reported a failed dial to the destination port.
    # The flag carries no stream id, so this is a session-wide count while
    # `Smux::Stream#refused?` marks the stream it belonged to.
    def connect_errors : Int32
      mux.connect_errors
    end

    # The agent's version, as its handshake reported it. Decides whether smux
    # keepalive is used.
    def agent_version : String?
      @ssm.agent_version
    end

    def closed? : Bool
      @ssm.closed?
    end

    def close_reason : CloseReason?
      @ssm.close_reason
    end

    def error : Exception?
      @ssm.error
    end

    # Terminates the session on the control plane and closes every forwarded
    # stream.
    def terminate : Nil
      @ssm.terminate
      @mux.try(&.close)
    end

    # Both sides have to keep keepalive: the agent decides from our advertised
    # client version, we decide from its version, and our NOPs would keep an
    # otherwise idle session alive even if only one side wanted them.
    private def keepalive? : Bool
      case setting = @settings.keepalive
      when Bool
        setting
      else
        !PortForwarding::Version.keepalive_disabled?(@ssm.agent_version) &&
          !PortForwarding::Version.keepalive_disabled_for_client?(@settings.ssm.client_version)
      end
    end

    private def smux_config : Smux::Config
      Smux::Config.new(
        max_frame_size: @settings.max_frame_size,
        receive_buffer: @settings.receive_buffer,
        keepalive_interval: keepalive? ? @settings.keepalive_interval : nil,
        keepalive_timeout: @settings.keepalive_timeout)
    end
  end
end
