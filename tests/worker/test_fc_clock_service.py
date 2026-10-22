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
