"""The privileged guest helper accepts only one bounded binary timestamp."""
import importlib.util
from pathlib import Path
import socket
import struct

import pytest

spec = importlib.util.spec_from_file_location('fc_sync_clock', Path(__file__).parents[2] / 'deploy/firecracker/sync_clock.py')
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


def test_clock_service_sets_only_realtime_and_acknowledges(monkeypatch):
    calls = []
    monkeypatch.setattr(helper.time, 'clock_settime', lambda *args: calls.append(args))
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with client, server:
        client.sendall(struct.pack('!d', 1792636200.5))
        helper.synchronize(server)
        assert client.recv(16) == b'OK'
    assert calls == [(helper.time.CLOCK_REALTIME, 1792636200.5)]


@pytest.mark.parametrize('raw', [b'', b'123', b'x'*64, struct.pack('!d', float('nan')), struct.pack('!d', 0)])
def test_clock_service_rejects_malformed_requests(monkeypatch, raw):
    monkeypatch.setattr(helper.time, 'clock_settime', lambda *_: pytest.fail('invalid clock set'))
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with client, server:
        client.sendall(raw)
        if not raw:
            client.shutdown(socket.SHUT_WR)
        with pytest.raises(ValueError):
            helper.synchronize(server)


def test_nonroot_agent_uses_clock_service_without_forwarding_engine_parameters(monkeypatch):
    from blastbox.worker import fc_warm
    def denied(*_):
        raise PermissionError('non-root')
    monkeypatch.setattr(fc_warm.time, 'clock_settime', denied)
    monkeypatch.setattr(fc_warm.Path, 'exists', lambda _: True)
    calls = []
    class ClockSocket:
        def __enter__(self): return self
        def __exit__(self, *_): pass
        def settimeout(self, value): assert value == 5
        def connect(self, path): assert path == '/tmp/blastbox-clock.sock'
        def sendall(self, raw): calls.append(struct.unpack('!d', raw)[0])
        def recv(self, _): return b'OK'
    monkeypatch.setattr(fc_warm.socket, 'socket', lambda *args: ClockSocket())
    fc_warm._set_host_clock(1792636200.5)
    assert calls == [1792636200.5]


def test_numeric_worker_clock_service_exits_after_one_request(tmp_path, monkeypatch):
    import os
    import threading
    import time
    path = tmp_path/'clock.sock'
    monkeypatch.setattr(helper, 'SOCKET_PATH', str(path))
    calls, errors = [], []
    monkeypatch.setattr(helper.time, 'clock_settime', lambda *args: calls.append(args))
    monkeypatch.setattr(helper.os, 'chown', lambda p, uid, gid: calls.append(('owner', uid, gid)))
    def run():
        try:
            helper.main('10001')
        except Exception as exc:
            errors.append(exc)
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    for _ in range(100):
        if path.exists() and (path.stat().st_mode & 0o777) == 0o600:
            break
        time.sleep(.01)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(2)
        # The service chowns/chmods BEFORE listen() (deliberately: nobody may connect while the
        # socket is still open to everyone), so the mode can be final a moment before it
        # accepts: retry the refused connect briefly rather than race it.
        for _ in range(200):
            try:
                client.connect(str(path))
                break
            except ConnectionRefusedError:
                time.sleep(.01)
        assert os.stat(path).st_mode & 0o777 == 0o600
        client.sendall(struct.pack('!d', 1792636200.5))
        assert client.recv(16) == b'OK'
    thread.join(2)
    assert not thread.is_alive() and not errors and not path.exists()
    assert calls == [('owner',10001,10001),(helper.time.CLOCK_REALTIME,1792636200.5)]
