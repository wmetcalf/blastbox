"""Text that is not well-formed Unicode must never cost a run its result."""
from __future__ import annotations

import hashlib
import json
import os

import pytest

from blastbox.contract import Detection, EmbeddedResource, ExtractedText, Record, Warning
from blastbox.contract.envelope import DeclaredArtifact, envelope_from_json
from blastbox.host.trust import validate_worker_output
from blastbox.limits import Limits
from blastbox.worker.engine import DetonationResult
from blastbox.worker.harness import run_detonation

HALF = "a\ud800b"
NAME = os.fsdecode(b"rechnung\xff.exe")          # a file name on disk that is not UTF-8


def _det(label="file"):
    return Detection(label=label, mime="application/octet-stream", confidence=1.0, source="t")


def _run(tmp_path, make):
    class Engine:
        name = "t"

        def detonate(self, input, outdir, limits):
            return make(outdir)

    src = tmp_path / "in"
    src.write_bytes(b"x")
    out = tmp_path / "out"
    assert run_detonation(Engine(), input_path=src, output_dir=out, limits=Limits()) == 0
    raw = (out / "metadata.json").read_bytes()
    return json.loads(raw.decode("utf-8")), out, hashlib.sha256(b"x").hexdigest()


def test_every_place_an_engine_can_put_it(tmp_path):
    def make(outdir):
        (outdir / "body.txt").write_text("kept")
        root = EmbeddedResource(embedded_path=NAME, content_type="x/y", depth=0,
                                metadata=Record(fields={"title": HALF, "list": [HALF, 1], HALF: "k",
                                                        "inner": Record(fields={"n": NAME})}),
                                children=[ExtractedText(text=HALF, char_count=3)])
        root.metadata.fields["later"] = HALF       # set after validation, as engines do
        root.children.append(Record(fields={"late": NAME}))
        return DetonationResult(payload=root, detected=_det(HALF),
                                warnings=[Warning(code="w", message=NAME, context=HALF)],
                                artifacts=[DeclaredArtifact(id="body", path="body.txt", kind="text")])

    doc, out, sha = _run(tmp_path, make)
    half, name = "a\\ud800b", "rechnung\\udcff.exe"
    assert doc["status"] == "ok" and doc["detected"]["label"] == half
    assert doc["warnings"] == [{"code": "w", "message": name, "context": half}]
    root = doc["payload"]
    assert root["embedded_path"] == name
    fields = root["metadata"]["fields"]
    assert (fields["title"], fields["later"], fields["list"], fields[half]) == (half, half, [half, 1], "k")
    assert fields["inner"]["fields"]["n"] == name
    assert root["children"][0]["text"] == half and root["children"][1]["fields"]["late"] == name
    # The host takes it, and what it hashes is the file as the worker wrote it.
    env = validate_worker_output(output_dir=out, input_sha256=sha, engine="t", limits=Limits())
    assert env.artifacts[0].sha256 == hashlib.sha256(b"kept").hexdigest()
    assert env.model_dump_json(by_alias=True).encode() == (out / "metadata.json").read_bytes()


def test_a_field_stays_within_its_bound():
    """Written out it would be six times as long, and the bound would refuse the result."""
    node = EmbeddedResource(embedded_path="\ud800" * 4096, content_type="x/y", depth=0)
    assert node.embedded_path == "\ufffd" * 4096
    assert Warning(code="w", message="x" * 1999 + "\udcff").message == "x" * 1999 + "\ufffd"
    node.embedded_path = "\ud800" * 4096
    from blastbox.contract.nodes import write_out_tree
    write_out_tree(node)
    assert node.embedded_path == "\ufffd" * 4096


def test_two_entries_whose_names_become_equal_both_stay():
    fields = Record(fields={"\ud800": 1, "\\ud800": 2}).fields
    assert fields == {"\\ud800'": 1, "\\ud800": 2}


def test_ordinary_text_is_not_touched():
    text = "caf\u00e9 \U0001f600 \\ud800"
    given = {"a": text, "l": [text]}
    rec = Record(fields=given)
    assert rec.fields == given
    assert ExtractedText(text=text, char_count=1).text == text


def test_a_host_writes_out_what_another_worker_sent():
    raw = json.dumps({"engine": "t", "status": "ok", "input_sha256": "a" * 64,
                      "detected": {"label": "f", "mime": "x", "confidence": 1, "source": "s"},
                      "artifacts": [], "warnings": [{"code": "w", "message": HALF}],
                      "payload": {"_type": "embedded_resource", "embedded_path": NAME, "content_type": "x",
                                  "depth": 0, "metadata": {"_type": "record", "fields": {"t": HALF}}}})
    env = envelope_from_json(raw.encode())
    env.model_dump_json(by_alias=True)
    assert env.payload.metadata.fields == {"t": "a\\ud800b"}


@pytest.mark.parametrize("message", ["x" * 5000, "bad name " + NAME])
def test_an_engine_that_raises_any_text_still_leaves_a_result(tmp_path, message):
    def make(outdir):
        raise RuntimeError(message)
    doc, *_ = _run(tmp_path, make)
    assert doc["status"] == "engine_error" and doc["warnings"][0]["code"] == "engine_error"


def test_a_result_that_cannot_be_serialized_is_an_engine_error(tmp_path):
    def make(outdir):
        rec = Record(fields={"secret": "text"})
        rec.fields["n"] = object()
        return DetonationResult(payload=rec, detected=_det(), artifacts=[])
    doc, out, sha = _run(tmp_path, make)
    assert doc["status"] == "engine_error" and "secret" not in json.dumps(doc)
    assert validate_worker_output(output_dir=out, input_sha256=sha, engine="t", limits=Limits()).status == "engine_error"


def test_a_declared_file_whose_name_is_not_utf8_is_an_engine_error(tmp_path):
    """Its written-out path names no file. The run says so; it does not vanish."""
    def make(outdir):
        (outdir / NAME).write_bytes(b"x")
        return DetonationResult(payload=Record(fields={}), detected=_det(),
                                artifacts=[DeclaredArtifact(id="a", path=NAME, kind="raw")])
    doc, *_ = _run(tmp_path, make)
    assert doc["status"] == "engine_error" and "missing" in doc["warnings"][0]["message"]
