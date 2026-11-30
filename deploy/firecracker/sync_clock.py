"""One clock update before untrusted input, then exit. Started by guest PID 1.

The engine agent stays non-root. This service gives no process capabilities and
installs no setuid program. Its socket is accessible only to the configured
worker UID and disappears after the first request.
"""
from __future__ import annotations

import math
import os
import pwd
import socket
import struct
import sys
import time
from pathlib import Path

SOCKET_PATH = '/tmp/blastbox-clock.sock'


def synchronize(conn: socket.socket) -> None:
    conn.settimeout(5)
    raw = conn.recv(64)
    if len(raw) != 8:
        raise ValueError('clock request must contain one timestamp')
    value, = struct.unpack('!d', raw)
    if not math.isfinite(value) or not 946684800 <= value <= 4102444800:
        raise ValueError('invalid host clock timestamp')
    time.clock_settime(time.CLOCK_REALTIME, value)
    conn.sendall(b'OK')


def main(user: str) -> None:
    if user.isdecimal():
        uid = gid = int(user)
    else:
        account = pwd.getpwnam(user)
        uid, gid = account.pw_uid, account.pw_gid
    path = Path(SOCKET_PATH)
    # /tmp was freshly mounted by init. Never replace an unexpected socket.
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(str(path))
        os.chown(path, uid, gid)
        os.chmod(path, 0o600)
        listener.listen(1)
        try:
            conn, _ = listener.accept()
            with conn:
                synchronize(conn)
        finally:
            path.unlink(missing_ok=True)


if __name__ == '__main__':
    main(sys.argv[1])
