"""BLASTBOX_CLAIM_PEPPER_FILE: the node signing key's pepper, separate from BLASTBOX_API_KEY."""
from __future__ import annotations

import os

import pytest

from blastbox.host import node_auth
from blastbox.host.jobs.memory import InMemoryJobStore
from blastbox.host.node_auth import PEPPER_FILE_ENV, resolve_claim_secret, resolve_pepper


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.delenv(PEPPER_FILE_ENV, raising=False)
    monkeypatch.delenv(node_auth.SECRET_FILE_ENV, raising=False)


def _pepper(tmp_path, data=b"p" * 40, mode=0o600):
    p = tmp_path / "pepper"
    p.write_bytes(data)
    p.chmod(mode)
    return p


def test_unset_falls_back_to_the_api_key():
    assert resolve_pepper("k") == (b"k", "api-key")
    assert resolve_pepper(None) == (None, "none")


def test_the_file_wins_over_the_api_key(tmp_path, monkeypatch):
    monkeypatch.setenv(PEPPER_FILE_ENV, str(_pepper(tmp_path, b"p" * 40 + b"\n")))
    assert resolve_pepper("k") == (b"p" * 40, "file")


@pytest.mark.parametrize("data,mode,why", [
    (b"short", 0o600, "under 32 bytes"),
    (b"p" * 40, 0o640, "other users"),
    (b"p" * 5000, 0o600, "over 4096"),
])
def test_an_unusable_file_raises(tmp_path, monkeypatch, data, mode, why):
    monkeypatch.setenv(PEPPER_FILE_ENV, str(_pepper(tmp_path, data, mode)))
    with pytest.raises(RuntimeError, match=why):
        resolve_pepper("k")


def test_a_missing_or_linked_file_raises(tmp_path, monkeypatch):
    monkeypatch.setenv(PEPPER_FILE_ENV, str(tmp_path / "absent"))
    with pytest.raises(RuntimeError, match="cannot open"):
        resolve_pepper("k")
    real = _pepper(tmp_path)
    link = tmp_path / "link"
    os.symlink(real, link)
    monkeypatch.setenv(PEPPER_FILE_ENV, str(link))
    with pytest.raises(RuntimeError, match="cannot open"):
        resolve_pepper("k")


def test_api_key_rotation_no_longer_moves_the_signing_key(tmp_path, monkeypatch):
    store = InMemoryJobStore()
    monkeypatch.setenv(PEPPER_FILE_ENV, str(_pepper(tmp_path)))
    k1 = resolve_claim_secret(store, tmp_path, pepper=resolve_pepper("one")[0])
    k2 = resolve_claim_secret(store, tmp_path, pepper=resolve_pepper("two")[0])
    assert k1 == k2
    monkeypatch.delenv(PEPPER_FILE_ENV)
    assert resolve_claim_secret(store, tmp_path, pepper=resolve_pepper("one")[0]) != k1


def test_write_pepper(tmp_path):
    p = node_auth.write_pepper(tmp_path / "p")
    assert p.stat().st_mode & 0o777 == 0o600 and len(p.read_text().strip()) == 64
    with pytest.raises(FileExistsError):
        node_auth.write_pepper(p)


def _built_pepper(tmp_path, monkeypatch, api_key):
    """The pepper build_app hands the node-claim routes."""
    from blastbox.host.ingress import app as app_mod
    from blastbox.host.ingress import node_claim

    seen = {}
    real = node_claim.register_node_claim_routes

    def spy(app, **kw):
        seen["pepper"] = kw.get("pepper")
        return real(app, **kw)
    monkeypatch.setattr(node_claim, "register_node_claim_routes", spy)
    app_mod.build_app(job_store=InMemoryJobStore(), job_root=tmp_path / "jobs",
                      allowed_engines={"e"}, api_key=api_key)
    return seen["pepper"]


def test_build_app_uses_the_pepper_file(tmp_path, monkeypatch):
    monkeypatch.setenv(PEPPER_FILE_ENV, str(_pepper(tmp_path)))
    assert _built_pepper(tmp_path, monkeypatch, "apikey") == b"p" * 40
    monkeypatch.delenv(PEPPER_FILE_ENV)
    assert _built_pepper(tmp_path, monkeypatch, "apikey") == b"apikey"


def test_build_app_refuses_a_broken_pepper_file(tmp_path, monkeypatch):
    monkeypatch.setenv(PEPPER_FILE_ENV, str(_pepper(tmp_path, b"x")))
    with pytest.raises(RuntimeError, match="under 32 bytes"):
        _built_pepper(tmp_path, monkeypatch, "apikey")


def test_a_blank_pepper_env_is_an_error_not_unset(monkeypatch):
    monkeypatch.setenv(PEPPER_FILE_ENV, "   ")
    with pytest.raises(RuntimeError, match="blank"):
        resolve_pepper("k")


def test_a_bad_pepper_file_fails_before_build_app_persists_anything(tmp_path, monkeypatch):
    from blastbox.host import canary
    from blastbox.host.ingress import app as app_mod

    called = []
    monkeypatch.setattr(canary, "check_blob_target_agreement", lambda *a, **k: called.append(1))
    monkeypatch.setenv(PEPPER_FILE_ENV, str(_pepper(tmp_path, b"x")))
    with pytest.raises(RuntimeError, match="under 32 bytes"):
        app_mod.build_app(job_store=InMemoryJobStore(), job_root=tmp_path / "jobs",
                          allowed_engines={"e"}, api_key="k")
    assert called == []


def test_an_oversized_file_with_whitespace_at_the_boundary_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv(PEPPER_FILE_ENV, str(_pepper(tmp_path, b"p" * 4096 + b"\nsecret-suffix")))
    with pytest.raises(RuntimeError, match="over 4096"):
        resolve_pepper("k")
