"""
bsd_pwn.packet — packet build/dump helpers.

These are the helpers every pwn client re-implements: pack uint16 big-endian,
pack uint32 big-endian, hex-dump, marker-fill with a distinctive byte pattern
so corrupted memory in a crash can be traced back to the input.
"""

import struct


def u8(v: int) -> bytes:
    return bytes([v & 0xFF])


def u16(v: int) -> bytes:
    """Pack a uint16 in network byte order."""
    return struct.pack("!H", v & 0xFFFF)


def u32(v: int) -> bytes:
    """Pack a uint32 in network byte order."""
    return struct.pack("!I", v & 0xFFFFFFFF)


def u64(v: int) -> bytes:
    """Pack a uint64 in network byte order."""
    return struct.pack("!Q", v & 0xFFFFFFFFFFFFFFFF)


def from_hex(s: str) -> bytes:
    """Bytes from a hex string. Tolerates spaces, colons, dashes, 0x prefixes."""
    cleaned = "".join(c for c in s if c in "0123456789abcdefABCDEF")
    if len(cleaned) % 2:
        raise ValueError(f"odd hex length: {len(cleaned)}")
    return bytes.fromhex(cleaned)


def hexdump(buf: bytes, width: int = 16, prefix: str = "    ") -> str:
    """Return a multi-line hex+ASCII dump."""
    out = []
    for off in range(0, len(buf), width):
        chunk = buf[off:off + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{prefix}{off:04x}  {hex_part:<{width*3}}  {ascii_part}")
    return "\n".join(out)


def marker(size: int, pattern: bytes = b"\xde\xad\xbe\xef") -> bytes:
    """Fill `size` bytes with a repeating distinctive marker pattern.

    Useful for OOB-write payloads: if the target crashes and the corrupted
    register / memory region contains the marker bytes, that's direct
    evidence the attacker bytes propagated to the crash site.

    Default pattern: 0xDEADBEEF. Researchers often use 0x99...42...1337 or
    other distinctive sequences to disambiguate multiple markers.
    """
    if not pattern:
        raise ValueError("pattern must be non-empty")
    n = size // len(pattern)
    r = size % len(pattern)
    return pattern * n + pattern[:r]


def align(buf: bytes, boundary: int, pad: int = 0) -> bytes:
    """Pad `buf` up to a `boundary` multiple with `pad` byte (default zero)."""
    rem = (-len(buf)) % boundary
    return buf + bytes([pad]) * rem
