"""
bsd_pwn.sockets — socket setup helpers.

Common patterns:
- raw IPv6 socket bound to an interface's link-local address
- multicast group join (IPv6)
- TCP client to an arbitrary host:port
- UDP socket bound to a specific source port
"""

import os
import socket
import struct
import sys


def ifindex(name: str) -> int:
    """Return the kernel ifindex for an interface name (Linux+BSD)."""
    return socket.if_nametoindex(name)


def raw_ipv6(proto: int, iface: str | None = None) -> socket.socket:
    """Open a raw IPv6 socket for `proto` (e.g. 88 for EIGRP, 89 for OSPF).

    If `iface` is given, bind output to that interface so multicast Tx uses
    its link-local address. Requires root / CAP_NET_RAW.
    """
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, proto)
    if iface:
        idx = ifindex(iface)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF,
                     struct.pack("@I", idx))
        # Force hop limit 1 for link-local routing protocols (OSPFv3 etc).
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS,
                     struct.pack("@i", 1))
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS,
                     struct.pack("@i", 1))
    return s


def join_multicast_v6(sock: socket.socket, group: str, iface: str) -> None:
    """Join an IPv6 multicast group (e.g. ff02::a for EIGRP, ff02::5 for OSPFv3)."""
    idx = ifindex(iface)
    group_bin = socket.inet_pton(socket.AF_INET6, group)
    mreq = group_bin + struct.pack("@I", idx)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)


def tcp_client(host: str, port: int, timeout: float = 5.0) -> socket.socket:
    """Connect a TCP socket to host:port. Supports IPv4/IPv6 automatically."""
    last_err = None
    for af, socktype, proto, _, sa in socket.getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    ):
        try:
            s = socket.socket(af, socktype, proto)
            s.settimeout(timeout)
            s.connect(sa)
            return s
        except OSError as e:
            last_err = e
            try:
                s.close()
            except Exception:
                pass
    raise last_err or OSError(f"could not connect to {host}:{port}")


def udp_client(host: str, port: int, source_port: int | None = None,
               iface: str | None = None) -> tuple[socket.socket, tuple]:
    """UDP socket ready to send to (host, port). Optionally bind a source port
    and/or an interface (Linux SO_BINDTODEVICE — needs root).

    Returns (socket, dest_sockaddr).
    """
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    af, socktype, proto, _, sa = infos[0]
    s = socket.socket(af, socktype, proto)
    if source_port is not None:
        bind_addr = "::" if af == socket.AF_INET6 else "0.0.0.0"
        s.bind((bind_addr, source_port))
    if iface is not None and sys.platform.startswith("linux"):
        s.setsockopt(socket.SOL_SOCKET, 25, iface.encode())  # SO_BINDTODEVICE = 25
    return s, sa


def linklocal_addr(iface: str) -> str:
    """Best-effort: return the IPv6 link-local (fe80::/10) address of `iface`.

    Linux-only path uses /proc/net/if_inet6. BSD path uses `ifconfig` parsing.
    Returns the fe80:: string or raises if not found.
    """
    if os.path.exists("/proc/net/if_inet6"):
        with open("/proc/net/if_inet6") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) < 6:
                    continue
                addr_hex, _idx, _plen, _scope, _flags, name = parts[:6]
                if name != iface:
                    continue
                # 8 groups of 4 hex chars, no colons
                addr = ":".join(addr_hex[i:i + 4] for i in range(0, 32, 4))
                if addr.startswith("fe80"):
                    return addr
        raise RuntimeError(f"no IPv6 link-local on {iface}")
    # Fallback: shell out (BSD)
    import subprocess
    out = subprocess.check_output(["ifconfig", iface], text=True)
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("inet6 fe80"):
            return line.split()[1].split("%")[0]
    raise RuntimeError(f"no IPv6 link-local on {iface}")
