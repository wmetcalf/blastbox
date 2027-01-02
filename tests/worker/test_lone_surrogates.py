"""Text that is not well-formed Unicode must never cost a run its result."""
from __future__ import annotations

import hashlib
import json
import os
from itertools import product
from urllib.parse import urlsplit

import pytest
from pydantic import BaseModel, ConfigDict, ValidationError

from blastbox.contract import leaf
from blastbox.contract import Detection, EmbeddedResource, ExtractedText, Record, Warning
from blastbox.contract.envelope import DeclaredArtifact, envelope_from_json
from blastbox.errors import OutputTrustError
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
    write_out_tree(node, max_depth=128)
    assert node.embedded_path == "\ufffd" * 4096


def test_two_entries_whose_names_become_equal_both_stay():
    fields = Record(fields={"\ud800": 1, "\\ud800": 2}).fields
    assert fields == {"\\ud800'1": 1, "\\ud800": 2}


def test_many_names_that_become_equal_stay_short():
    """Longer and longer names for them would make megabytes of a few kilobytes."""
    given = {"".join(c): n for n, c in enumerate(product(("\ud800", "\\ud800"), repeat=11))}
    fields = Record(fields=given).fields
    assert sorted(fields.values()) == list(range(2048))
    assert max(map(len, fields)) <= 11 * 6 + 5


def test_a_child_given_as_a_dict_keeps_its_own_bounds():
    child = {"_type": "embedded_resource", "embedded_path": "\ud800" * 4096, "content_type": "x", "depth": 1,
             "metadata": {"_type": "record", "fields": {"t": HALF}}}
    root = EmbeddedResource(embedded_path="/", content_type="x", depth=0, children=[child])
    assert root.children[0].embedded_path == "\ufffd" * 4096
    assert root.children[0].metadata.fields == {"t": "a\\ud800b"}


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


@pytest.mark.parametrize("message", ["x" * 5000, "bad name " + NAME, "\ud800" * 600_000])
def test_an_engine_that_raises_any_text_still_leaves_a_result(tmp_path, message):
    def make(outdir):
        raise RuntimeError(message)
    doc, out, sha = _run(tmp_path, make)
    assert doc["status"] == "engine_error" and doc["warnings"][0]["code"] == "engine_error"
    assert validate_worker_output(output_dir=out, input_sha256=sha, engine="t", limits=Limits())


def test_a_result_that_cannot_be_serialized_is_an_engine_error(tmp_path):
    def make(outdir):
        rec = Record(fields={"secret": "text"})
        rec.fields["n"] = object()
        return DetonationResult(payload=rec, detected=_det(), artifacts=[])
    doc, out, sha = _run(tmp_path, make)
    assert doc["status"] == "engine_error" and "secret" not in json.dumps(doc)
    assert validate_worker_output(output_dir=out, input_sha256=sha, engine="t", limits=Limits()).status == "engine_error"


def _records(depth, inner):
    for _ in range(depth):
        inner = Record(fields={"n": inner})
    return inner


@pytest.mark.parametrize("depth,ok", [(62, True), (63, False), (300, False), (5000, False)])
def test_nesting_the_host_refuses_is_an_engine_error(tmp_path, depth, ok):
    """pydantic never finished serializing some hundred levels, and nothing was written."""
    doc, out, sha = _run(tmp_path, lambda _outdir: DetonationResult(
        payload=_records(depth, Record(fields={"x": "y"})), detected=_det(),
        warnings=[], artifacts=[]))
    assert doc["status"] == ("ok" if ok else "engine_error")
    assert ok or "nesting exceeds maximum depth" in doc["warnings"][0]["message"]
    validate_worker_output(output_dir=out, input_sha256=sha, engine="t", limits=Limits())


def test_a_nested_payload_is_walked_once(monkeypatch):
    calls = 0
    real = leaf.written_out

    def _counted(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(leaf, "written_out", _counted)
    data = {"_type": "record", "fields": {"x": ["a\ud800"] * 1000}}
    for _ in range(40):
        data = {"_type": "record", "fields": {"n": data}}
    node = Record.model_validate(data)
    assert calls < 2500
    for _ in range(40):
        node = node.fields["n"]
    assert node.fields["x"] == ["a\\ud800"] * 1000


def test_a_list_shared_at_every_level_is_walked_once():
    """Some sixty lists, and 2**60 ways to reach the last one."""
    shared = ["a\ud800"]
    for _ in range(60):
        shared = [shared, shared]
    out = leaf.written_out(shared)
    for _ in range(60):
        assert out[0] is out[1]
        out = out[0]
    assert out == ["a\\ud800"]


@pytest.mark.parametrize("field,value", [("path", "x\ud800y"), ("kind", "\ud800"), ("path", "x" * 5000)])
def test_an_artifact_no_worker_could_declare_is_the_workers_fault(tmp_path, field, value):
    def make(outdir):
        (outdir / "a").write_text("x")
        return DetonationResult(payload=Record(), detected=_det(), warnings=[],
                                artifacts=[DeclaredArtifact(id="a", path="a", kind="k")])

    doc, out, sha = _run(tmp_path, make)
    doc["artifacts"][0][field] = value
    (out / "metadata.json").write_text(json.dumps(doc))
    with pytest.raises(OutputTrustError, match="^metadata.json failed schema validation$"):
        validate_worker_output(output_dir=out, input_sha256=sha, engine="t", limits=Limits())


def test_a_named_tuple_is_written_out_as_its_items():
    url = urlsplit("https://x.test/a\ud800")
    assert Record(fields={"url": url}).fields["url"] == ["https", "x.test", "/a\\ud800", "", ""]


def test_a_cycle_is_refused_as_any_bad_value_is():
    cycle: list = []
    cycle.append(cycle)
    with pytest.raises(ValidationError):
        Record(fields={"v": cycle})
    node = Record()
    node.fields["v"] = cycle
    from blastbox.contract.nodes import write_out_tree
    with pytest.raises(ValueError, match="nesting exceeds"):
        write_out_tree(node, max_depth=128)


@pytest.mark.parametrize("frozen", [False, True])
def test_an_engines_own_model_inside_a_node_is_written_out(frozen):
    class Section(BaseModel):
        model_config = ConfigDict(frozen=frozen)
        title: str
        meta: Record

    class Report(Record):
        section: Section

    from blastbox.contract.nodes import write_out_tree
    node = Report(section=Section(title=HALF, meta=Record()))
    node.section.meta.fields["late"] = NAME
    write_out_tree(node, max_depth=128)
    assert node.section.title == "a\\ud800b"
    assert node.section.meta.fields["late"] == "rechnung\\udcff.exe"
    node.model_dump_json()


def test_a_declared_file_whose_name_is_not_utf8_is_an_engine_error(tmp_path):
    """The run says so; it does not vanish, and no other file is sealed in its place."""
    def make(outdir):
        (outdir / NAME).write_bytes(b"x")
        (outdir / "rechnung\\udcff.exe").write_bytes(b"another file")
        return DetonationResult(payload=Record(fields={}), detected=_det(),
                                artifacts=[DeclaredArtifact(id="a", path=NAME, kind="raw")])
    doc, *_ = _run(tmp_path, make)
    assert doc["status"] == "engine_error" and doc["artifacts"] == []
