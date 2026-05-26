"""
bsd_pwn — shared plumbing for live-test pwn clients against BSD network daemons.

Mk II pipeline priority 4 tool. Extracts the ~70% of code that's duplicated
across `ldp_pwn.py` (LDP/TCP), `ospf6d_pwn.py` (OSPFv3/multicast), and
`iked_pwn_scapy.py` (IKEv2/UDP). The protocol-state-machines stay in the
per-protocol clients; this library handles:

- Socket setup (raw, multicast, IPv6 link-local source binding)
- Internet checksum + Fletcher-16 / Fletcher-32 (one's-complement, modular)
- Packet build helpers (16/32-bit pack/unpack, hex dump, marker fill)
- Receive loop with select() timeout
- Common logging shim (timestamp + colour-coded prefix)

USAGE

  from bsd_pwn import sockets, checksum, packet, recv, log

  s = sockets.raw_ipv6_multicast(iface="ens33", group="ff02::a", proto=88)
  pkt = packet.pack(b'\\x02\\x01' + ...)
  pkt[2:4] = checksum.internet(pkt).to_bytes(2, 'big')
  s.send(pkt)
  reply = recv.with_timeout(s, 2.0)

The library is intentionally small. No protocol abstraction layer — that
belongs in each per-protocol client. The boundary is "would you write this
helper a second time if you were starting from scratch?" If yes, it's here.
"""

__version__ = "0.1.0"

from . import checksum  # noqa: F401
from . import packet    # noqa: F401
from . import sockets   # noqa: F401
from . import recv      # noqa: F401
from . import log       # noqa: F401
