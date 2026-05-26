"""
bsd_pwn.recv — receive helpers with timeouts.

Common pattern: send a packet, wait up to T seconds for a reply, parse or
discard, repeat.
"""

import select
import socket
import time


def with_timeout(sock: socket.socket, timeout: float,
                 bufsize: int = 65536) -> tuple[bytes, tuple] | None:
    """Wait up to `timeout` seconds for a single packet on `sock`.

    Returns (data, addr) on success, None on timeout.
    """
    ready, _, _ = select.select([sock], [], [], timeout)
    if not ready:
        return None
    data, addr = sock.recvfrom(bufsize)
    return data, addr


def drain(sock: socket.socket, total_seconds: float,
          bufsize: int = 65536) -> list[tuple[bytes, tuple]]:
    """Collect every packet received in the next `total_seconds`.

    Useful for capturing flurries of responses (e.g. all the LSAs sent after
    an OSPFv3 adjacency-up). Returns a list of (data, addr) tuples.
    """
    deadline = time.monotonic() + total_seconds
    out = []
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        ready, _, _ = select.select([sock], [], [], remaining)
        if not ready:
            break
        try:
            data, addr = sock.recvfrom(bufsize)
            out.append((data, addr))
        except (BlockingIOError, InterruptedError):
            continue
    return out


def expect_type(sock: socket.socket, timeout: float, type_byte_offset: int,
                expected_type: int, max_attempts: int = 16,
                bufsize: int = 65536) -> tuple[bytes, tuple] | None:
    """Receive packets up to `max_attempts` times waiting for one whose
    byte at `type_byte_offset` equals `expected_type`. Other packets are
    discarded. Returns the matching packet or None on timeout/exhaustion.
    """
    deadline = time.monotonic() + timeout
    for _ in range(max_attempts):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        ready, _, _ = select.select([sock], [], [], remaining)
        if not ready:
            return None
        data, addr = sock.recvfrom(bufsize)
        if len(data) > type_byte_offset and data[type_byte_offset] == expected_type:
            return data, addr
    return None
