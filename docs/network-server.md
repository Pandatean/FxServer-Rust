# Signed private IPv4 game listener

The default game listener remains loopback-only. For a trusted private network,
choose one IPv4 address assigned to the host. A minimal TOML example follows.

```toml
bind = "192.168.10.20:30120"
local_game = true
private_game = true
max_clients = 2

[convars]
sv_lan = "false"
```

Set `CFX_SERVER_ID` and `CFX_TICKET_PUBLIC_KEY` in the server process environment
using the expected ticket server identity and corresponding base64 RSA public
key. Each client needs a valid signed GTA V ticket for that identity and GUID.
The process can serve status without a verifier, but cannot admit players in
this mode. Changing `sv_lan` at runtime cannot disable verification. The test
fixture supplies disposable credentials for tests only.

HTTP and UDP share the configured address and port. The listener accepts
loopback and RFC 1918 sources. Private addresses can be routed across networks.
Keep both protocols on a trusted network and avoid forwarding or proxying
them. HTTP carries session tokens in cleartext. The same listener serves
status and resource HTTP handlers, so review those resources before enabling
access. Existing HTTP limits, Origin checks, peer blocking and proxy rules
remain in effect. Session tokens for configuration and package downloads and
the ENet handshake are bound to the peer IP. Use the same address for direct
connect and downloads unless intentionally configuring a file server.

Wildcard addresses, public addresses, IPv6, endpoint lists and local voice
are rejected in this mode. A single IPv4 loopback bind supports isolated
testing, including port zero. UDP discovery supports direct queries. This
setting does not provision tickets, register a public listing or implement
broadcast discovery.

## Verification scope

Run `cargo test --locked private_game`. The tests cover configuration,
simulated private and disallowed peers, signed HTTP admission, discovery,
token binding, package access and session attachment. The process test
binds only to loopback and uses the signed audit fixture to check identity
policy, replay rejection, the advertised file URL and an RPF2 download.
A real LAN connection with issued credentials and stock FXServer 38781
comparison remain unverified.
