# bsd_pwn — shared plumbing for live-test pwn clients

Priority 4 of the Mk II pipeline. A small Python library that factors out the
~70 % of code duplicated across three hand-written pwn clients (`ldp_pwn.py`,
`ospf6d_pwn.py`, `iked_pwn_scapy.py`).

## Scope

This is **plumbing only**. The library handles:

| Module | Concern |
|---|---|
| `bsd_pwn.checksum` | RFC 1071 Internet checksum + Fletcher-16 + OSPF-positional Fletcher |
| `bsd_pwn.packet`   | u8/u16/u32/u64 pack, hex parsing, hex dump, marker-fill, alignment |
| `bsd_pwn.sockets`  | raw IPv6 socket, multicast join, TCP client, UDP client, link-local addr lookup |
| `bsd_pwn.recv`     | timeout receive, packet drain, expect-type filter |
| `bsd_pwn.log`      | minimal timestamped + colour-coded logger |

Out of scope: protocol state machines, packet-format encoders for specific
RFCs, attestation, anything that requires per-protocol knowledge. Those
belong in each pwn client.

## Usage

```python
from bsd_pwn import sockets, checksum, packet, recv, log

# Listen for EIGRPv6 hellos on ens33
s = sockets.raw_ipv6(proto=88, iface="ens33")
sockets.join_multicast_v6(s, "ff02::a", iface="ens33")

# Build a malformed EIGRP packet
hdr = packet.u8(2) + packet.u8(1) + packet.u16(0) + packet.u32(0)
# ... TLVs ...
buf = bytearray(hdr + tlv_blob)
buf[2:4] = checksum.internet(buf).to_bytes(2, "big")

log.fire(f"firing {len(buf)} bytes")
log.info(packet.hexdump(buf))
s.sendto(bytes(buf), ("ff02::a", 0))

# Wait for a hello back to confirm the daemon is still up
reply = recv.with_timeout(s, 2.0)
if reply is None:
    log.warn("no reply — daemon may have died (intended)")
else:
    log.rx(f"got {len(reply[0])} bytes from {reply[1]}")
```

## What this does NOT replace

- Full Scapy-style packet builders (we don't need them — raw bytes are fine
  for malformed-packet research)
- pwntools (orthogonal — pwntools targets userland process exploitation, this
  targets remote network daemons)
- The per-protocol state machines: LDP TCP+INIT+KEEPALIVE handshake, OSPFv3
  Hello/DBDesc/LSReq/LSUpd adjacency, IKEv2 SA_INIT etc. Those stay in their
  per-protocol clients (`ldp_pwn.py`, `ospf6d_pwn.py`, `iked_pwn_scapy.py`)
  because they're the bit each pwn actually differs on.

## Install

The library is pure stdlib. No pip dependencies. Just put `bsd_pwn/` on the
Python path:

```python
import sys
sys.path.insert(0, "/path/to/Security_Research/tools/04_live")
from bsd_pwn import sockets  # etc.
```

Or copy the `bsd_pwn/` directory next to your pwn client.

## Status

Built 2026-05-19. Not yet retrofitted into the existing pwn clients (~30 min
refactor each when convenient — drops their line count by ~30–40 %). The
real test will be the next protocol pwn client written from scratch using
this library; effort should drop from ~3 hours to ~1 hour for a moderately
complex protocol.
