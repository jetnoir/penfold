"""
bsd_pwn.log — minimal logging shim with timestamp + level-coded prefix.

The pwn clients in this campaign all rolled their own colour-coded print
helpers. This factors out a tiny common one. Not a full logging framework —
just enough that every protocol client doesn't reinvent it.
"""

import sys
import time


_COLOURS = {
    "RX":   "\033[36m",   # cyan
    "TX":   "\033[35m",   # magenta
    "INFO": "\033[37m",   # white
    "OK":   "\033[32m",   # green
    "WARN": "\033[33m",   # yellow
    "ERR":  "\033[31m",   # red
    "FIRE": "\033[1;31m", # bold red for the actual attack send
}
_RESET = "\033[0m"


def _emit(level: str, msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    use_colour = sys.stderr.isatty()
    prefix = f"[{ts}] {level:<4}"
    if use_colour:
        prefix = f"{_COLOURS.get(level, '')}{prefix}{_RESET}"
    print(f"{prefix}  {msg}", file=sys.stderr, flush=True)


def rx(msg: str)   -> None: _emit("RX",   msg)
def tx(msg: str)   -> None: _emit("TX",   msg)
def info(msg: str) -> None: _emit("INFO", msg)
def ok(msg: str)   -> None: _emit("OK",   msg)
def warn(msg: str) -> None: _emit("WARN", msg)
def err(msg: str)  -> None: _emit("ERR",  msg)
def fire(msg: str) -> None: _emit("FIRE", msg)
