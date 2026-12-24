#!/usr/bin/env python3
"""Fail-closed TCP egress probe for the isolated OLA test namespaces.

The probe sends no application data. A successful TCP handshake to the public
control address is a hard failure. Any connect error/timeout is recorded as
blocked; this is a narrow negative control, not a proof against every possible
egress path or destination.
"""
from __future__ import annotations

import errno
import socket
import sys

TARGET = ("1.1.1.1", 443)


def main() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(4.0)
    try:
        result = sock.connect_ex(TARGET)
    except OSError as exc:
        result = exc.errno or errno.EIO
    finally:
        sock.close()

    if result == 0:
        print("EGRESS_REACHABLE target=1.1.1.1:443")
        return 1

    print(f"EGRESS_BLOCKED target=1.1.1.1:443 connect_errno={result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())