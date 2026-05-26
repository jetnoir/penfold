"""
bsd_pwn.checksum — checksum primitives for network-protocol pwn clients.

Includes:
- `internet(buf)`         — RFC 1071 16-bit one's-complement Internet checksum
- `fletcher16(buf)`       — Fletcher-16 (OSPF LSAck / similar)
- `fletcher_ospf(buf, off)` — OSPF-specific Fletcher with the body-offset
                              convention that puts the checksum bytes at a
                              fixed offset relative to the start of the
                              packet (per RFC 2328 §16)

All functions take bytes-like input and return an integer suitable for
struct.pack('!H', ...).
"""


def internet(buf: bytes) -> int:
    """RFC 1071 16-bit one's-complement Internet checksum.

    Standard IP/UDP/TCP/EIGRP/etc. checksum. The buffer's checksum field
    should be zeroed before calling.
    """
    if len(buf) % 2:
        buf = buf + b"\x00"
    s = 0
    for i in range(0, len(buf), 2):
        s += (buf[i] << 8) | buf[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def fletcher16(buf: bytes) -> int:
    """Fletcher-16, modulo 255. Returns a 16-bit value c0 << 8 | c1."""
    c0 = c1 = 0
    for b in buf:
        c0 = (c0 + b) % 255
        c1 = (c1 + c0) % 255
    return (c1 << 8) | c0


def fletcher_ospf(packet: bytearray, checksum_offset: int = 12) -> int:
    """OSPF LSA Fletcher checksum per RFC 2328 Annex B.

    Sets `packet[checksum_offset:checksum_offset+2]` to the computed value
    in place AND returns the 16-bit value for caller verification.

    The OSPF variant has a positional twist: the checksum bytes themselves
    sit at `checksum_offset` inside the LSA. The algorithm computes c0 and
    c1 over the whole LSA (with the checksum field zeroed), then derives the
    two checksum bytes such that placing them at `checksum_offset` makes the
    whole LSA a valid Fletcher-16-checksum-zero block.
    """
    # Zero the checksum field
    packet[checksum_offset] = 0
    packet[checksum_offset + 1] = 0

    c0 = c1 = 0
    for b in packet:
        c0 = (c0 + b) % 255
        c1 = (c1 + c0) % 255

    # Solve for x, y such that placing (x, y) at checksum_offset makes the
    # complete checksum zero. Standard derivation from RFC 2328 Annex B.
    x = ((len(packet) - checksum_offset - 1) * c0 - c1) % 255
    if x <= 0:
        x += 255
    y = (510 - c0 - x) % 255
    if y <= 0:
        y += 255

    packet[checksum_offset] = x
    packet[checksum_offset + 1] = y
    return (x << 8) | y


def verify_internet(buf: bytes) -> bool:
    """Returns True if `buf`'s internet checksum is zero (i.e. valid)."""
    if len(buf) % 2:
        buf = buf + b"\x00"
    s = 0
    for i in range(0, len(buf), 2):
        s += (buf[i] << 8) | buf[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s == 0xFFFF
