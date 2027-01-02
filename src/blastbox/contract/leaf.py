"""Leaf types: the shared vocabulary every engine can reuse."""
from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_HEX_RE = re.compile(r"\A[0-9a-fA-F]+\Z")
_SAFE_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")
# Expected hex length per hash algorithm (None = any positive hex length).
_HASH_HEXLEN: dict[str, int | None] = {
    "sha256": 64, "phash": 16, "dhash": 16, "ahash": 16, "colorhash": None,
}


_LONE_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def written_out(value: Any, limit: int | None = None, *, nested: bool = True,
                _seen: dict[int, Any] | None = None) -> Any:
    """``value`` with every lone surrogate in its text written out as visible text (``\\udcff``).

    No UTF-8 JSON can carry one, and hostile input can put one anywhere an engine quotes it (a
    ``&#xD800;`` in a title, a file name that is not UTF-8), so refusing it let a sample suppress
    the whole result. ``limit`` is the field's length bound: where the longer spelling would break
    it, each surrogate becomes one U+FFFD instead. ``nested=False`` leaves the dicts inside a dict
    alone. Returns ``value`` itself if nothing changed."""
    if isinstance(value, str):
        if not _LONE_SURROGATE_RE.search(value):
            return value
        text = value.encode("utf-8", "backslashreplace").decode("utf-8")
        return text if limit is None or len(text) <= limit else _LONE_SURROGATE_RE.sub("\ufffd", value)
    if not isinstance(value, (list, tuple, dict)):
        return value
    # Lists that hold one list twice, level after level, are few objects but very many paths.
    seen: dict[int, Any] = {} if _seen is None else _seen
    if id(value) in seen:
        return seen[id(value)]
    out: Any = value
    if not isinstance(value, dict):
        items = [written_out(v, _seen=seen) for v in value]
        if any(a is not b for a, b in zip(value, items)):
            # Not type(value)(items): a named tuple takes its fields one by one.
            out = items if isinstance(value, list) else tuple(items)
    else:
        fields: dict[Any, Any] = {}
        used: dict[Any, int] = {}
        changed = False
        for k, v in value.items():
            name = written_out(k)
            item = written_out(v, _seen=seen) if nested or not isinstance(v, dict) else v
            changed |= name is not k or item is not v
            key = name
            while key is not k and (key in value or key in fields):
                # Another entry has this name: both stay. Counted, since hostile input can name
                # thousands of entries that all become the same.
                used[name] = used.get(name, 0) + 1
                key = f"{name}'{used[name]}"
            fields[key] = item
        if changed:
            out = fields
    seen[id(value)] = out
    return out


def _max_length(model: type[BaseModel], name: str) -> int | None:
    # By field name only: the one aliased field, `type` (`_type`), is a Literal without a bound.
    field = model.model_fields.get(name)
    return next((m.max_length for m in field.metadata if hasattr(m, "max_length")), None) if field else None


def _holds_dict(value: Any) -> bool:
    return isinstance(value, dict) or (
        isinstance(value, (list, tuple)) and any(isinstance(v, dict) for v in value))


class _WellFormed(BaseModel):
    """Text a contract model is given is written out before any bound looks at it: a bounded
    string refuses a lone surrogate outright."""

    @model_validator(mode="before")
    @classmethod
    def _write_out(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        # A dict of another field is a model still to be built: it does this itself, with the
        # bounds of its own fields, which the longer text would break here.
        # So is a dict inside ``Record.fields``: walking it here as well, at every level, would
        # make a nested payload cost its depth times its size.
        try:
            out = {k: written_out(v, nested=False) if k == "fields" else
                   v if _holds_dict(v) else written_out(v, _max_length(cls, k))
                   for k, v in data.items()}
        except RecursionError:
            return data         # a cycle, or lists without end: for pydantic to refuse
        return out if any(out[k] is not v for k, v in data.items()) else data


class _Frozen(_WellFormed):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Hash(_Frozen):
    algo: Literal["sha256", "phash", "dhash", "ahash", "colorhash"]
    value: str

    @field_validator("value")
    @classmethod
    def _hex(cls, v: str, info) -> str:
        if not _HEX_RE.match(v):
            raise ValueError("hash value must be hex")
        expected = _HASH_HEXLEN.get(info.data.get("algo"))
        if expected is not None and len(v) != expected:
            raise ValueError(f"expected {expected} hex chars, got {len(v)}")
        return v.lower()


def phash_hex_to_int8(hex_str: str) -> int:
    """Convert a 16-char unsigned-64-bit hex pHash to a signed int64.

    A ``phash`` ``Hash.value`` is a 16-char unsigned 64-bit hex string, but the
    similarity index stores it as a signed two's-complement int64 (Postgres
    ``BIGINT``) so pg_bktree's SP-GiST opclass can range-scan it for Hamming
    distance. Values with the high bit set are reinterpreted as negative. The
    same mapping is applied on query so round-trips are exact, and the Hamming
    math is masked back to unsigned 64-bit so the sign reinterpretation never
    affects distance. Consolidated here from the two identical ClippyShot
    bodies (dispatcher + api).
    """
    val = int(hex_str, 16)
    if val >= 1 << 63:
        val -= 1 << 64
    return val


def int8_to_phash_hex(value: int) -> str:
    """Inverse of :func:`phash_hex_to_int8`: signed int64 -> 16-char unsigned hex."""
    return f"{value & ((1 << 64) - 1):016x}"


class ArtifactRef(_Frozen):
    """A reference into the Envelope's artifact set by id (never a path)."""
    id: str

    @field_validator("id")
    @classmethod
    def _safe(cls, v: str) -> str:
        if not _SAFE_ID_RE.match(v):
            raise ValueError("artifact id must match [A-Za-z0-9._-]{1,128}")
        return v


class Detection(_Frozen):
    label: str = Field(min_length=1, max_length=64)
    mime: str = Field(max_length=255)
    confidence: float = Field(ge=0.0, le=1.0)
    source: str = Field(min_length=1, max_length=32)


class Warning(_Frozen):
    code: str = Field(min_length=1, max_length=64)
    message: str = Field(max_length=2000)
    context: str | None = Field(default=None, max_length=255)


class Dimensions(_Frozen):
    width: float = Field(gt=0)
    height: float = Field(gt=0)
    unit: Literal["mm", "px", "pt"]


class Lang(_Frozen):
    code: str = Field(min_length=2, max_length=64)
