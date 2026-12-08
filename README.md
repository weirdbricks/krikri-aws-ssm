# krikri-aws-ssm

Native AWS Systems Manager (SSM) Session Manager client in pure Crystal, for
[`krikri-playbook`](https://github.com/weirdbricks/krikri). It speaks the SSM
data-channel protocol itself, so the controller needs **no AWS CLI** and **no
`session-manager-plugin`** - only the SSM agent on the target and the usual AWS
permissions.

## What it does

- `ssm:StartSession` / `ResumeSession` / `TerminateSession`, SigV4-signed
  (JSON 1.1), with an endpoint override.
- The Session Manager data channel: 120-byte binary framing, handshake,
  sequenced input/output with acknowledgements and retransmission, liveness.
- KMS session encryption (accounts whose Session Manager preferences mandate
  it), AES-256-GCM.
- The standard AWS credential chain: environment, shared profiles
  (`credential_process`, `role_arn` + `source_profile` / `credential_source`,
  `web_identity_token_file`/IRSA), SSO cache + `sso:GetRoleCredentials`, IMDSv2,
  ECS container credentials.
- MFA-token AssumeRole (`mfa_serial`) with `SerialNumber` + `TokenCode`: the
  code is read from the terminal with echo suppressed, or from an injected
  `mfa_token_provider`. Piped stdin and other non-interactive runs without a
  provider fail with a clear error rather than guessing. A credential refresh
  prompts again (a deliberate divergence: botocore refuses to refresh MFA
  credentials).
- Port forwarding: one `AWS-StartPortForwardingSession` session multiplexed with
  smux (protocol version 1), where each `open_stream` is a TCP connection the
  agent dials on the target. See `docs/port-forwarding.md`.

It is a byte-stream session library: the Ansible-shaped shell protocol, file
transfer and error text live in krikri, not here.

## Not in scope

- The AWS CLI and `session-manager-plugin` (by design).
- S3 file staging (krikri moves bytes through the session itself).
- `AWS-StartSSHSession` (the ssh transport wraps this shard's byte stream in
  krikri instead) and Windows sessions.
- `AWS-StartPortForwardingSessionToRemoteHost` (forwarding to a host *behind*
  the target): only the target's own port is implemented.

## Requirements and permissions

- Controller: Crystal `>= 1.13.0`, egress to `ssm.<region>.amazonaws.com` and
  the data-channel host returned in `StreamUrl`.
- Target: SSM agent, registered as a managed node.
- Caller: `ssm:StartSession`, `ssm:ResumeSession`, `ssm:TerminateSession`, the
  `ssmmessages` channel actions, and `kms:GenerateDataKey` when sessions are
  encrypted (the target's instance profile needs `kms:Decrypt`).

## Usage (sketch)

```crystal
require "krikri-aws-ssm"

settings = KrikriAwsSsm::Settings.new(
  target: "i-0123456789abcdef0",
  region: "us-east-2",
)

session = KrikriAwsSsm::Session.open(settings)
session.write("printf 'hello\\n'\n".to_slice)
while output = session.read?
  print String.new(output.bytes)
end
session.terminate
```

Port forwarding:

```crystal
settings = KrikriAwsSsm::PortForwardingSettings.new("i-0123456789abcdef0", 873,
  region: "us-east-2")

session = KrikriAwsSsm::PortForwardingSession.open(settings)
stream = session.open_stream          # one TCP connection to port 873
stream.write(request.to_slice)
IO.copy(stream, response)             # forwarded bytes, as an IO
stream.close
session.terminate
```

The session is refused if the agent does not negotiate a `Port` session, and a
destination port the agent cannot dial shows up as `session.connect_errors` plus
`stream.refused?` (see `docs/port-forwarding.md`).

See the specs for the full public API surface.

## Development

```sh
shards install
crystal spec                 # full suite
just test                    # parallel spec run
crystal tool format src spec --check
crystal lib/ameba/bin/ameba.cr
```

Live tests against a real SSM target are opt-in (`KRIKRI_SSM_LIVE=1`,
`SSM_TARGET`, `SSM_REGION`, optional `SSM_ASSUME_ROLE_ARN`) and never run in
CI. `terraform/` provisions the SSM-only AL2023 target, a KMS key whose
preferences document mandates encryption, and a role to assume; destroy it
after each validation round.

Port forwarding is covered hermetically only: the smux codec, the multiplexer
and the session type are exercised in-process against the fake gateway and
agent. Live verification is blocked on AWS credentials - `docs/port-forwarding.md`
has the exact commands, including the AWS CLI line whose behaviour this shard
matches.

The throughput test streams `SSM_LIVE_SUSTAINED_BYTES` (4 MiB by default) and
fails below `SSM_LIVE_MIN_KIBPS` (64 KiB/s by default), printing
`Session#stats`: message and ack rates, peak pending, retransmissions and
round-trip percentiles. `SSM_LIVE_NO_NAGLE=1` and
`SSM_LIVE_SEND_WINDOW_BYTES=16777216` rerun it with the pre-0.2.2 transport and
send window for an A/B. A sustained-download test moves the same amount back
and only reports by default; `SSM_LIVE_MIN_DOWNLOAD_KIBPS` adds a floor.
`SSM_LIVE_DOCUMENT` names a session document other than the account default,
for example one without `kmsKeyId` for an unencrypted A/B.

Bulk transfers: the agent limits messages per second, not bytes, so a caller
moving large payloads should opt into big frames (`chunk_size = 16384`,
`send_window_bytes = 262144`, `retransmit_on_deadline = true`,
`min_retransmission_timeout = 10.milliseconds`) and write in large batches;
measured ~2x over a home uplink and ~30x in-region (see `docs/protocol.md`,
Throughput). The defaults stay reference-compatible.

Downstream tests drive sessions in-process through the fake gateway/agent
harness: `require "krikri-aws-ssm/testing"`. `FakeAgent::Options#shell_env`
merges extra variables into the agent's pty shell (a stub `sudo`, a PATH), and
`FakeGateway#control_failure` answers every SSM control-plane action with a
given status and body. The gateway's getters are `Channel`s, which are Iterators
here: never poll them with `empty?` (it consumes a value and blocks on an empty
channel); use `FakeGateway#next_upgrade_result` or a `select`.

Development deps mirror krikri: `ameba` 1.7.0 and the
`weirdbricks/minitest.cr` fork (`v1.7.0-weirdbricks.2`).

## License and provenance

MIT (see `LICENSE`). This is a derivative of the open-source reference
implementations, not a clean-room project - see `NOTICE` for the sources and
attribution.
