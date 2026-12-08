# The smux frame layer AWS Session Manager port forwarding runs over a session
# data channel, protocol version 1.
#
# `Smux::Reader`/`Smux::Frame` are the codec, `Smux::Mux` is the multiplexer and
# `Smux::Stream` is one forwarded byte stream. Nothing here knows about SSM: the
# mux frames over a `Smux::Transport`, which the port-forwarding session
# implements on top of the byte-stream `Session`.
#
# Provenance: the frame layout, command numbers, default limits and roles are
# read from `xtaci/smux` (MIT) as vendored by `aws/session-manager-plugin` and
# `aws/amazon-ssm-agent` v1.5.15; see `NOTICE` and `docs/port-forwarding.md`.
require "./smux/frame"
require "./smux/transport"
require "./smux/stream"
require "./smux/mux"

module KrikriAwsSsm::Smux
end
