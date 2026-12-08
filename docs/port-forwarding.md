# Port forwarding (smux over the data channel)

Status: working spec transcribed from the reference implementations, like
`docs/protocol.md`. Nothing here may be "confirmed" against this shard's own
output.

## What it is, and why this shard wants it

A plain Session Manager session is a byte stream: terminal output in, terminal
input out. Port forwarding is the same data-channel session with an
**`AWS-StartPortForwardingSession`** document and a multiplexing layer on top
of that byte stream: AWS uses `xtaci/smux` protocol version 1, so one session
can carry many independent TCP connections to the target.

That matters here because a consumer can then forward the target's own service
socket instead of staging a helper binary on the target: `openrsync-crystal-ssm`
currently uploads and runs a pipe bridge to get a clean byte stream out of the
pty; over a forwarded port it talks to an ordinary TCP endpoint (an rsync
daemon, an sshd, a file server) with no process, no staging tree and no pty
quirk.

The layering is:

```
Smux::Mux          frames, streams, flow control        (no SSM knowledge)
Smux::Transport    read(buffer) / write(bytes) / close   (byte pipe)
PortForwarding::Transport   ... implemented over KrikriAwsSsm::Session
Session            SSM data channel: input_stream_data / output_stream_data
```

## Provenance

The frame layout, command numbers, default limits and the client/server roles
are read from `xtaci/smux` (MIT License):

- `aws/session-manager-plugin` `mainline`, `vendor/src/github.com/xtaci/smux`
  (the client AWS ships; `MuxPortForwarding`, `src/sessionmanagerplugin/
  session/portsession/muxportforwarding.go`);
- `aws/amazon-ssm-agent` 3.3.x, `vendor/github.com/xtaci/smux` **v1.5.15** (the
  agent; `agent/session/plugins/port/port_mux.go`).

Both AWS implementations call `smux.DefaultConfig()`, whose `Version` is 1.
No code was copied: the types, checks and buffering are this shard's, taken
from the layout and behaviour documented there. `NOTICE` records the source.

## Session start: document and handshake

| | Plain interactive session | Port-forwarding session |
|---|---|---|
| `StartSession.DocumentName` | account default, or `SSM-SessionManagerRunShell` | `AWS-StartPortForwardingSession` |
| `StartSession.Parameters` | shell profile etc. | `portNumber` and `localPortNumber` (arrays of one string) |
| Agent's `SessionType` action | `Standard_Stream` | `Port`, with `Properties` |
| Client role | terminal bytes | smux client |

`PortForwardingSettings#parameters` sends exactly `portNumber` and
`localPortNumber`. Do **not** add `type` there: the service relays it into the
properties the agent receives (`{"type":"LocalPortForwarding"}` selects the
multiplexed port plugin on the agent), but `type` is not a parameter of the
document and `StartSession` rejects a parameter a document does not declare
(`InvalidParameters`).

For a port session the agent's handshake action carries the relayed document
parameters, and the plugin reads them from there (it only takes `Target` from
the CLI's `StartSession` arguments). `Session#session_properties` exposes the
object verbatim; `PortForwardingSession` never needs it, but it is in the
diagnostics.

### Version gates

The agent picks the *multiplexed* port plugin only when the handshake
response's `ClientVersion` says the client can do it, and both sides add a smux
keepalive switch on top:

| Gate | Constant | Meaning |
|---|---|---|
| agent | `muxSupportedClientVersion = "1.1.70"` | client must be **strictly newer** than this or the agent runs the single-connection port session |
| agent | `muxKeepAliveDisabledAfterThisClientVersion = "1.2.331.0"` | agent turns **its** smux keepalive off for newer clients |
| plugin | `TCPMultiplexingWithSmuxKeepAliveDisabledAfterThisAgentVersion = "3.1.1511.0"` | plugin turns **its** smux keepalive off for newer agents |

Consequences this shard encodes:

- `PortForwardingSettings::DEFAULT_CLIENT_VERSION = "1.2.764.0"`, not the
  byte-stream `Settings#client_version` default of `"1.0.0"`: at `1.0.0` the
  agent would run `BasicPortForwarding` (one connection, no smux) and every
  frame this shard writes would be interpreted as terminal input.
  `PortForwardingSettings.new` refuses a `client_version` at or below 1.1.70.
- smux keepalive (NOP every 10s, session closed after 30s of silence) is off
  unless **both** gates say otherwise, because a NOP is data-channel traffic:
  it defeats the Session Manager idle timeout the service uses to reclaim
  abandoned sessions. `Smux::Config#keepalive_interval` is nil for the same
  reason.

## Frame format

8-byte header, little-endian integers, then the payload.

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 1 | Version | `1` |
| 1 | 1 | Command | see below |
| 2 | 2 | Length | payload bytes, **little-endian**, at most `MaxFrameSize` |
| 4 | 4 | StreamId | **little-endian** |
| 8 | n | Payload | PSH only |

`smux.DefaultConfig()`: `MaxFrameSize = 32768`, `MaxReceiveBuffer = 4194304`,
`KeepAliveInterval = 10s`, `KeepAliveTimeout = 30s`; the accept backlog is
1024 streams.

| Cmd | Name | Payload | Meaning |
|---|---|---|---|
| 0 | `cmdSYN` | none | open a stream |
| 1 | `cmdFIN` | none | the sender writes no more on this stream |
| 2 | `cmdPSH` | yes | stream payload |
| 3 | `cmdNOP` | none | keepalive, stream id 0 |

`cmdUPD` (4) exists only in protocol version 2: it carries an 8-byte
`consumed`/`window` pair for per-stream flow control. Version 1 never sends it
and this shard rejects it, rather than reading its payload as the next frame.

## Flow control

Version 1 has **one session-wide receive buffer**, not a per-stream window:
`MaxReceiveBuffer` (4 MiB) of unread peer payload across all streams. The
receive loop stops reading the transport while that budget is exhausted, and a
stream's `read` returns the bytes it consumed to the budget. There is no
`cmdUPD`, no per-stream window, and therefore no per-stream block: a peer that
never reads one stream stalls every stream once the shared budget is gone,
which is the reference behaviour.

Over SSM the transport's own buffering sits on top: the mux reader pulls from
`Session#read?`, whose queue is capped by `Settings#output_buffer_limit` (64 MiB
default). An application that stops reading therefore does not block the
websocket reader (that would stall acknowledgements and deadlock an upload);
the session is closed with `OutputBufferExceeded` once the cap is reached. The
4 MiB smux budget is what bounds memory in normal operation.

## Stream ids and roles

`newSession` seeds the counter at 1 for a client and 0 for a server, and
`OpenStream` adds 2 before using it: a **client's first stream is 3**, then 5,
7, ...; a **server's first is 2**, then 4, 6, ... . Each side may only open ids
of its own parity. AWS's plugin is the client (`smux.Client`) and the agent is
the server (`smux.Server`); the agent accepts a stream, dials the document's
port on the target, and copies bytes both ways.

A SYN for an id that already exists is a duplicate and is ignored. A SYN whose
parity belongs to the receiver is a collision with a stream the receiver will
open later; the reference ignores it, which loses the collision silently, so
this shard closes the session with `ProtocolError` instead.

## Refused connections

When the agent cannot dial the destination port it sends a `Flag` payload
(payload type 10, **big-endian uint32**, value 3 = `ConnectToPortError`) and
then closes the stream it could not serve. The flag payload carries **no stream
id**, so AWS's plugin can only print a message.

This shard keeps the session-wide count (`PortForwardingSession#connect_errors`,
`Mux#connect_errors`) and attributes the flag to the oldest stream this side
opened that the peer has not sent a byte for (`Mux#mark_connect_error`,
`Smux::Stream#refused?`). A refused stream reads 0 from then on: it ends without
ever delivering a byte.

Other `Flag` values (`DisconnectToPort` = 1, `TerminateSession` = 2) are the
agent's terminal control flags; a port session only receives the first.

## Closing

Version 1 has no half-close: `Stream#close` sends FIN and forgets the stream,
so a closed stream's blocked reader is released and any later payload for that
id is discarded. A consumer that copies a local socket into a stream should
close the stream when *either* direction finishes, which is what the AWS
plugin's `handleDataTransfer` does.

## Hostile-peer rules this shard enforces

Everything a peer can make this side do is bounded before it is used. The
receive path refuses, with `ProtocolError`:

- a version other than 1;
- any command outside 0-3 (including the version-2 `cmdUPD`, and anything
  larger);
- a payload on SYN, FIN or NOP (the reference v1.5.15 receive loop would leave
  those bytes in the stream and misread the next header as a frame);
- a NOP whose stream id is not 0, and SYN/FIN/PSH on stream id 0;
- a payload longer than `max_frame_size`, refused from the header alone so the
  peer cannot make this side wait for bytes it never sends;
- a stream that ends inside a header or inside a frame's payload;
- a SYN on a stream id the receiver allocates (see above);
- more concurrent streams than `max_streams` (1024, the reference's accept
  backlog) - the reference blocks its accept queue instead.

`Mux#error` carries the failure; every stream's blocked read returns 0 at that
point, so a consumer checks `Mux#error` (or the session's `close_reason`) to
tell a failed session from a clean end.

## What a consumer does with it

`openrsync-crystal-ssm` currently gets a byte stream out of an SSM session by
uploading a pipe bridge and a runner to the target and pushing framed bytes
through the pty. With this session type that staging disappears: the consumer
opens one port-forwarding session and then, per connection,

```crystal
stream = session.open_stream          # Smux::Stream is an IO
spawn IO.copy(local_socket, stream)   # client -> target
IO.copy(stream, local_socket)         # target -> client
stream.close                          # or close when either direction ends
```

- The bytes are the target service's own protocol: nothing on the target has to
  understand SSM framing, and nothing has to be uploaded. The service the
  document's port names is stock (an rsync daemon, an sshd, a plain socket).
- Each `open_stream` is a separate connection, so concurrent transfers are
  concurrent smux streams over one session rather than one serialized pty.
- Version 1 has no half-close, so close the stream when either direction
  finishes, as the AWS plugin does.
- For a bulk transfer, opt into the settings `docs/protocol.md` measures
  (`chunk_size = 16384` is already the port default, plus
  `send_window_bytes = 256 KiB`, `retransmit_on_deadline = true`,
  `min_retransmission_timeout = 10.milliseconds`) and write in large batches:
  the agent limits SSM messages per second, and a frame is one message.

## Live verification (blocked here: no AWS credentials)

Nothing in this shard's suite talks to AWS. Live checks need an SSM-managed
target with the agent's port plugin, and a listener on the target:

```sh
# 1. control plane only: does the document exist and is the caller allowed?
aws ssm describe-document --name AWS-StartPortForwardingSession --region us-east-2

# 2. the same document through the AWS CLI (this is the behaviour to match):
aws ssm start-session --target i-0123456789abcdef0 --region us-east-2 \
  --document-name AWS-StartPortForwardingSession \
  --parameters '{"portNumber":["22"],"localPortNumber":["10522"]}'

# 3. this shard, against the same target:
KRIKRI_SSM_LIVE=1 SSM_TARGET=i-0123456789abcdef0 SSM_REGION=us-east-2 \
  crystal eval 'require "./src/krikri-aws-ssm";
    s = KrikriAwsSsm::PortForwardingSession.open(
      KrikriAwsSsm::PortForwardingSettings.new(ENV["SSM_TARGET"], 22));
    st = s.open_stream; p IO.copy(st, STDOUT); st.close; s.terminate'
```

Step 3 is the scripted form of what a live spec would do; it has not been run
from this checkout because the host has no credentials (the repository's live
specs are opt-in behind `KRIKRI_SSM_LIVE=1` and are skipped here).

## Pin list status

Pinned by `spec/smux_frame_spec.cr` (hand-written bytes, not this shard's
encoder):

- header layout, little-endian length and stream id, all four commands;
- refusals: wrong version, unknown command, `cmdUPD`, control frames with a
  payload, NOP with a stream id, stream 0, oversized length from the header
  alone, truncated header, truncated payload.

Pinned by `spec/smux_mux_spec.cr` (two in-process muxes over `IO.pipe`):

- concurrent streams round-trip; client ids from 3, server ids from 2;
- writes split at `max_frame_size`; FIN makes a read return 0;
- teardown closes every stream and unblocks readers;
- the shared receive budget stalls the reader when a consumer falls behind;
- keepalive sends NOP and closes a silent session;
- hostile SYN parity, oversized length, unknown-stream payload discarded,
  duplicate SYN ignored;
- failed-dial attribution.

Pinned by `spec/port_forwarding_spec.cr` (the in-process gateway and agent):

- `StartSession` carries the document and its two parameters, and no `type`;
- the handshake advertises a client version the agent multiplexes;
- one forwarded byte stream round-trips, several concurrently, and a refused
  port reports `connect_errors` plus `Stream#refused?`;
- a session the agent did not negotiate as `Port` fails and is terminated.

Not verified live: nothing above, all of it is hermetic. The gaps a live run
would close are the agent's real `Properties` relay (does `type` arrive as
`LocalPortForwarding`?), the real dial failure timing, and whether the SSM
send window needs the bulk settings for a sustained forwarded transfer.
