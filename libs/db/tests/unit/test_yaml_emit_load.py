"""The canonical emitter, the hardened loader and the safe bundle readers."""

import contextlib
import gzip
import io
import os
import signal
import tarfile
import zlib
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
import yaml as pyyaml
from _bundle_support import END, MANIFEST, tar_header, tar_member, write_archive
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agent_director_db.yamlio import ImportRejected
from agent_director_db.yamlio import load as load_module
from agent_director_db.yamlio.emit import (
    Fields,
    dump_documents,
    dump_mapping,
    literal_block_is_safe,
    tree_stats,
)
from agent_director_db.yamlio.load import Caps, load_document, open_bundle

# Characters a literal block must never hold, and a short example of each.
UNSAFE_FOR_LITERAL = {
    "trailing space": "a \nb",
    "trailing space on the last line": "a\nb ",
    "space-only line": "a\n  \nb",
    "leading space": " a\nb",
    "leading line break": "\na\nb",
    "tab": "a\tb\nc",
    "carriage return": "a\r\nb",
    "next line": "a\x85\nb",
    "line separator": "a \nb",
    "paragraph separator": "a \nb",
    "byte order mark": "a﻿\nb",
    "delete": "a\x7f\nb",
    "noncharacter fffe": "a￾\nb",
    "noncharacter ffff": "a￿\nb",
    "bell": "a\x07\nb",
    "form feed": "a\x0c\nb",
    "c1 control": "a\x9f\nb",
}


def record(**values: object) -> Fields:
    return Fields(values)


def round_trip(value: object) -> object:
    return load_document(dump_documents([Fields({"v": value})]))[0]["v"]


# --- The emitter ---------------------------------------------------------------


def test_the_same_data_gives_identical_bytes() -> None:
    first = dump_documents([record(name="a", body="x\ny\n", count=1, tags=["b", "a"])])
    second = dump_documents([record(name="a", body="x\ny\n", count=1, tags=["b", "a"])])
    assert first == second
    assert first.endswith(b"\n")
    assert b"\r" not in first


def test_an_empty_file_is_an_empty_list() -> None:
    assert dump_documents([]) == b"[]\n"
    assert load_document(b"[]\n") == []


@pytest.mark.parametrize(
    "text",
    [
        "on",
        "off",
        "no",
        "yes",
        "y",
        "n",
        "null",
        "~",
        "true",
        "1e5",
        "08",
        "0o7",
        "0x1f",
    ],
)
def test_ambiguous_strings_are_quoted_and_stay_strings(text: str) -> None:
    emitted = dump_documents([record(v=text)])
    assert f'v: "{text}"\n'.encode() in emitted
    assert load_document(emitted) == [{"v": text}]
    # A YAML 1.1 parser reads the same text, because the scalar is quoted.
    assert pyyaml.safe_load(emitted.decode("utf-8")) == [{"v": text}]


def test_data_keys_are_quoted_and_sorted_and_fixed_names_are_plain() -> None:
    data = {"on": 1, "b": {"z": 1, "a": 2}, "<<": 3}
    emitted = dump_documents([record(name="x", payload=data)]).decode("utf-8")
    assert "  - name:" in emitted
    assert (
        '      "<<": 3\n      "b":\n        "a": 2\n        "z": 1\n      "on": 1\n'
        in emitted
    )
    assert pyyaml.safe_load(emitted)[0]["payload"] == data


def test_a_fixed_field_name_must_be_plain_and_unambiguous() -> None:
    for name in ("on", "yes", "Upper", "has space", "a-b"):
        with pytest.raises(ValueError, match="fixed field name"):
            dump_documents([Fields({name: 1})])


def test_numbers_booleans_and_null_stay_native() -> None:
    emitted = dump_documents([record(a=1, b=-7, c=True, d=False, e=None, f=2.5)])
    assert (
        emitted
        == b"  - a: 1\n    b: -7\n    c: true\n    d: false\n    e: null\n    f: 2.5\n"
    )
    assert pyyaml.safe_load(emitted.decode()) == [
        {"a": 1, "b": -7, "c": True, "d": False, "e": None, "f": 2.5}
    ]


@pytest.mark.parametrize(
    "number", [1e-7, 1e20, 1.5e300, -2e-10, 1e16, 0.1, 100.0, -0.0]
)
def test_a_float_is_always_read_as_a_number_by_both_yaml_versions(
    number: float,
) -> None:
    emitted = dump_documents([record(v=number)])
    assert load_document(emitted)[0]["v"] == number
    assert pyyaml.safe_load(emitted.decode())[0]["v"] == number
    assert isinstance(pyyaml.safe_load(emitted.decode())[0]["v"], float)


def test_a_float_that_json_cannot_hold_is_refused() -> None:
    for number in (float("nan"), float("inf")):
        with pytest.raises(ValueError, match="non-finite"):
            dump_documents([record(v=number)])


def test_a_value_the_bundle_never_holds_is_refused() -> None:
    with pytest.raises(TypeError, match="cannot write"):
        dump_documents([record(v=b"bytes")])
    with pytest.raises(TypeError, match="must be text"):
        dump_documents([record(v={1: "a"})])


def test_a_multi_line_string_is_a_literal_block_only_when_that_is_safe() -> None:
    safe = dump_documents([record(v="line one\nline two\n")]).decode()
    assert "v: |\n" in safe
    assert pyyaml.safe_load(safe)[0]["v"] == "line one\nline two\n"
    for reason, text in UNSAFE_FOR_LITERAL.items():
        assert not literal_block_is_safe(text), reason
        emitted = dump_documents([record(v=text)])
        assert b"v: |" not in emitted, reason
        assert b'v: "' in emitted, reason
        assert load_document(emitted)[0]["v"] == text, reason


@pytest.mark.parametrize("char", ["\x7f", "￾", "￿"])
def test_the_characters_ruamel_refuses_in_a_block_are_escaped(char: str) -> None:
    text = f"first line\n{char} second line\nthird\n"
    emitted = dump_documents([record(v=text)])
    assert b"|" not in emitted
    assert load_document(emitted)[0]["v"] == text


def test_next_line_is_escaped_and_not_corrupted() -> None:
    text = "a\x85b"
    emitted = dump_documents([record(v=text)])
    assert b"\\N" in emitted
    assert load_document(emitted)[0]["v"] == text


def test_a_string_ending_in_line_breaks_keeps_them() -> None:
    for text in ("a\nb", "a\nb\n", "a\nb\n\n", "a\n\n\nb\n\n\n"):
        assert round_trip(text) == text


def test_a_long_string_folds_without_changing_its_value() -> None:
    words = " ".join(["word"] * 5000)
    escaped = ("é " * 3000) + "\x01 " + ("tail " * 2000)
    near_fold = "x" * 4090 + " y z\twrapped"
    for text in (words, escaped, near_fold, "a " * 40000):
        assert round_trip(text) == text
        emitted = dump_documents([record(v=text)])
        assert dump_documents(load_document(emitted)) == emitted


def test_a_long_or_multi_line_key_round_trips() -> None:
    for key in ("k" * 130, "line\nbreak", "é" * 200, " leading", "trailing "):
        data = {key: {"inner": 1}}
        assert round_trip(data) == data
        emitted = dump_documents([record(v=data)])
        assert dump_documents(load_document(emitted)) == emitted


def test_unicode_is_written_as_text_where_it_is_printable() -> None:
    emitted = dump_documents([record(v="café 中文")])
    assert "café 中文".encode() in emitted
    assert round_trip("\U0001f600 ퟿ ") == "\U0001f600 ퟿ "


def test_the_manifest_mapping_is_a_plain_top_level_mapping() -> None:
    emitted = dump_mapping(Fields({"format_version": 1, "files": {"a.yaml": "00"}}))
    assert emitted == b'format_version: 1\nfiles:\n  "a.yaml": "00"\n'


def test_tree_stats_match_the_loader_count() -> None:
    value: list[Any] = [{"a": [1, 2], "b": {"c": None}}]
    stats = tree_stats(value)
    # list, mapping, two keys, the list and its two items, the inner mapping,
    # its key and its value.
    assert (stats.nodes, stats.depth) == (10, 3)


# --- Property: every text survives, byte for byte -------------------------------

TEXT = st.text(st.characters(codec="utf-8", exclude_characters="\x00"))
SCALARS = st.one_of(
    TEXT,
    st.integers(),
    st.floats(allow_nan=False, allow_infinity=False),
    st.booleans(),
    st.none(),
)
JSON_LIKE = st.recursive(
    SCALARS,
    lambda children: st.one_of(
        st.lists(children, max_size=4), st.dictionaries(TEXT, children, max_size=4)
    ),
    max_leaves=12,
)


@settings(
    max_examples=5000,
    deadline=None,
    database=None,
    suppress_health_check=list(HealthCheck),
)
@given(value=JSON_LIKE, key=TEXT, extra=TEXT)
def test_every_text_value_and_key_round_trips_byte_for_byte(
    value: object, key: str, extra: str
) -> None:
    records = [Fields({"plain": extra, "payload": {key: value, "<<": extra}})]
    emitted = dump_documents(records)
    loaded = load_document(emitted)
    assert loaded == [{"plain": extra, "payload": {key: value, "<<": extra}}]
    assert dump_documents(loaded) == emitted


@pytest.mark.parametrize("char", ["\x7f", "￾", "￿", "﻿", "\x85", " ", " ", "\r", "\t"])
def test_explicit_multi_line_examples_round_trip(char: str) -> None:
    for text in (f"a\n{char}\nb", f"{char}a\nb\n", f"a\nb{char}\n", f"a{char}\n\nb"):
        emitted = dump_documents([record(v=text, payload={text: text})])
        loaded = load_document(emitted)
        assert loaded[0]["v"] == text
        assert loaded[0]["payload"] == {text: text}
        assert dump_documents(loaded) == emitted


# --- The loader ------------------------------------------------------------------


def reject(data: bytes, message: str, caps: Caps | None = None) -> None:
    with pytest.raises(ImportRejected) as caught:
        if caps is None:
            load_document(data)
        else:
            load_document(data, caps)
    assert str(caught.value) == message


def test_an_anchor_an_alias_and_a_tag_are_refused() -> None:
    reject(b"- &a 1\n- 2\n", "yaml: anchors are not allowed")
    reject(b"- &a 1\n- *a\n", "yaml: anchors are not allowed")
    reject(b"- *a\n", "yaml: aliases are not allowed")
    reject(b"- !!python/object:os.system {}\n", "yaml: explicit tags are not allowed")
    reject(b"- !!str 1\n", "yaml: explicit tags are not allowed")
    reject(b"- !!binary aGk=\n", "yaml: explicit tags are not allowed")


def test_an_alias_bomb_is_refused_before_it_expands() -> None:
    lines = ["a: &a [x, x, x, x, x, x, x, x, x]"]
    for index in range(1, 12):
        previous = chr(ord("a") + index - 1)
        name = chr(ord("a") + index)
        lines.append(f"{name}: &{name} [{', '.join(['*' + previous] * 9)}]")
    reject("\n".join(lines).encode(), "yaml: anchors are not allowed")


def test_a_duplicate_key_is_refused() -> None:
    with pytest.raises(ImportRejected, match="yaml: malformed document at line 3"):
        load_document(b'- a: 1\n  "b": 2\n  a: 3\n')


def test_a_plain_merge_key_is_refused_and_a_quoted_one_is_data() -> None:
    reject(b"- <<: {a: 1}\n", "yaml: a plain '<<' key is not allowed")
    reject(b"- {<<: 1}\n", "yaml: a plain '<<' key is not allowed")
    assert load_document(b'- "<<": 1\n') == [{"<<": 1}]
    assert load_document(b"- '<<': 1\n") == [{"<<": 1}]
    with pytest.raises(ImportRejected, match="yaml: malformed document"):
        load_document(b"- v: <<\n")


def test_nul_and_a_lone_surrogate_are_refused_as_value_and_as_key() -> None:
    message = "yaml: NUL and lone surrogates are not allowed"
    for escape in ('"\\0"', '"a\\0b"', '"\\ud800"', '"\\udfff"', '"x\\udc00y"'):
        reject(f"- v: {escape}\n".encode(), message)
        reject(f"- {escape}: 1\n".encode(), message)
    # A well-formed pair written as two escapes is two lone surrogates here.
    reject(b'- v: "\\ud83d\\ude00"\n', message)


def test_nesting_is_capped_at_64_levels() -> None:
    ok = b"[" * 64 + b"]" * 64 + b"\n"
    assert load_document(ok) is not None
    reject(b"[" * 65 + b"]" * 65 + b"\n", "yaml: nesting deeper than 64 levels")
    block = b"".join(b"  " * i + b"- \n" for i in range(65)) + b"  " * 65 + b"- x\n"
    reject(block, "yaml: nesting deeper than 64 levels")


def test_the_node_count_is_capped_before_construction() -> None:
    caps = Caps(max_members=1, max_total_bytes=1, max_nodes=10)
    load_document(b"[1, 2, 3, 4, 5, 6, 7, 8, 9]\n", caps)
    reject(
        b"[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]\n",
        "yaml: more than 10 nodes in one document",
        caps,
    )


def test_the_file_cap_is_enforced_on_the_bytes_given() -> None:
    caps = Caps(max_members=1, max_total_bytes=1, max_file_bytes=8)
    reject(b"- aaaaaaaaaaaa\n", "yaml: a file larger than 8 bytes", caps)


def test_more_than_one_document_is_refused() -> None:
    reject(b"- 1\n---\n- 2\n", "yaml: more than one document")


def test_malformed_yaml_is_refused_without_echoing_it() -> None:
    sentinel = "SENTINEL" + "value"
    with pytest.raises(ImportRejected) as caught:
        load_document(f"- [{sentinel}\n".encode())
    assert sentinel not in str(caught.value)
    assert str(caught.value).startswith("yaml: malformed document")


def test_a_plain_timestamp_a_non_text_key_and_a_non_finite_number_are_refused() -> None:
    reject(b"- 2026-01-01\n", "yaml: a value of an unsupported type")
    reject(b"- 2026-01-01T00:00:00Z\n", "yaml: a value of an unsupported type")
    reject(b"- 1: a\n", "yaml: a mapping key must be text")
    reject(b"- .inf\n", "yaml: a non-finite number is not allowed")
    reject(b"- .nan\n", "yaml: a non-finite number is not allowed")


# --- The readers -----------------------------------------------------------------


def read_all(source: Path) -> dict[str, bytes]:
    reader = open_bundle(source)
    try:
        manifest, signature = reader.head()
        found = {"manifest.yaml": manifest}
        if signature is not None:
            found["manifest.yaml.sig"] = signature
        found.update(dict(reader.members()))
        return found
    finally:
        reader.close()


def reject_bundle(source: Path, message: str) -> None:
    with pytest.raises(ImportRejected) as caught:
        read_all(source)
    assert str(caught.value) == message


def test_an_archive_and_a_directory_read_the_same_members(tmp_path: Path) -> None:
    members = {
        "manifest.yaml": b"m\n",
        "manifest.yaml.sig": b"s",
        "a.yaml": b"[]\n",
        "b.0001.yaml": b"[]\n",
    }
    archive = write_archive(
        tmp_path / "b.tar.gz",
        *(tar_member(name, data) for name, data in members.items()),
    )
    directory = tmp_path / "dir"
    directory.mkdir()
    for name, data in members.items():
        (directory / name).write_bytes(data)
    assert read_all(archive) == members
    assert read_all(directory) == members


def test_an_unsigned_archive_has_no_signature(tmp_path: Path) -> None:
    archive = write_archive(
        tmp_path / "b.tar.gz",
        tar_member("manifest.yaml", b"m\n"),
        tar_member("a.yaml", b"[]\n"),
    )
    reader = open_bundle(archive)
    manifest, signature = reader.head()
    assert (manifest, signature) == (b"m\n", None)
    assert dict(reader.members()) == {"a.yaml": b"[]\n"}
    reader.close()


def test_the_standard_tarfile_output_is_accepted(tmp_path: Path) -> None:
    path = tmp_path / "std.tar.gz"
    with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as handle:
        for name, data in (("manifest.yaml", b"m\n"), ("a.yaml", b"[]\n")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            handle.addfile(info, io.BytesIO(data))
    assert read_all(path) == {"manifest.yaml": b"m\n", "a.yaml": b"[]\n"}


@pytest.mark.parametrize(
    ("label", "member", "message"),
    [
        (
            "symlink",
            tar_header("a.yaml", 0, b"2"),
            "bundle: a symbolic link is not allowed",
        ),
        (
            "hardlink",
            tar_header("a.yaml", 0, b"1"),
            "bundle: a hard link is not allowed",
        ),
        ("device", tar_header("a.yaml", 0, b"3"), "bundle: a device is not allowed"),
        (
            "directory",
            tar_header("a.yaml", 0, b"5"),
            "bundle: a directory entry is not allowed",
        ),
        (
            "sparse",
            tar_header("a.yaml", 0, b"S"),
            "bundle: a sparse member is not allowed",
        ),
        (
            "pax",
            tar_header("a.yaml", 0, b"x"),
            "bundle: a PAX extended header is not allowed",
        ),
        (
            "gnu long name",
            tar_header("a.yaml", 0, b"L"),
            "bundle: a GNU long name is not allowed",
        ),
        (
            "contiguous",
            tar_header("a.yaml", 0, b"7"),
            "bundle: a contiguous-file member is not allowed",
        ),
        (
            "unknown type",
            tar_header("a.yaml", 0, b"Z"),
            "bundle: a member is not a regular file",
        ),
    ],
)
def test_an_archive_member_that_is_not_a_regular_file_is_refused(
    tmp_path: Path, label: str, member: bytes, message: str
) -> None:
    del label
    reject_bundle(write_archive(tmp_path / "b.tar.gz", MANIFEST, member), message)


def test_a_pax_header_that_overrides_the_path_or_size_is_refused(
    tmp_path: Path,
) -> None:
    for pax in ({"path": "agents.yaml"}, {"size": "5"}, {"linkpath": "x"}):
        path = tmp_path / f"pax-{next(iter(pax))}.tar.gz"
        with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT) as handle:
            first = tarfile.TarInfo("manifest.yaml")
            first.size = 2
            handle.addfile(first, io.BytesIO(b"m\n"))
            info = tarfile.TarInfo("a.yaml")
            info.size = 3
            info.pax_headers = pax
            handle.addfile(info, io.BytesIO(b"[]\n"))
        reject_bundle(path, "bundle: a PAX extended header is not allowed")


def test_a_gnu_sparse_member_made_by_tarfile_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "sparse.tar.gz"
    with tarfile.open(path, "w:gz", format=tarfile.GNU_FORMAT) as handle:
        first = tarfile.TarInfo("manifest.yaml")
        first.size = 2
        handle.addfile(first, io.BytesIO(b"m\n"))
        info = tarfile.TarInfo("a.yaml")
        info.type = tarfile.GNUTYPE_SPARSE
        info.size = 0
        handle.addfile(info)
    with pytest.raises(ImportRejected) as caught:
        read_all(path)
    assert str(caught.value) in {
        "bundle: a sparse member is not allowed",
        "bundle: the archive is not in ustar format",
    }


def test_a_member_whose_header_size_understates_its_data_is_refused(
    tmp_path: Path,
) -> None:
    understated = tar_header("a.yaml", 3) + b"[]\n" + b"X" * 600
    path = write_archive(tmp_path / "b.tar.gz", MANIFEST, understated)
    with pytest.raises(ImportRejected) as caught:
        read_all(path)
    assert str(caught.value) == "bundle: a malformed archive header"


def test_a_member_whose_header_size_overstates_its_data_is_refused(
    tmp_path: Path,
) -> None:
    path = write_archive(
        tmp_path / "b.tar.gz",
        MANIFEST,
        tar_header("a.yaml", 5000) + b"x" * 10,
        terminate=False,
    )
    reject_bundle(path, "bundle: the archive is truncated")


def test_names_outside_the_allowed_pattern_are_refused(tmp_path: Path) -> None:
    for name in (
        "../x.yaml",
        "/abs.yaml",
        "sub/a.yaml",
        "A.yaml",
        "a.yml",
        "a.0001.0002.yaml",
        ".hidden.yaml",
        "a..yaml",
    ):
        path = write_archive(tmp_path / "n.tar.gz", MANIFEST, tar_member(name, b"[]\n"))
        reject_bundle(path, "bundle: a member name is not allowed")


def test_a_long_name_prefix_is_refused(tmp_path: Path) -> None:
    path = write_archive(
        tmp_path / "b.tar.gz", MANIFEST, tar_member("a.yaml", b"[]\n", prefix=b"dir")
    )
    reject_bundle(path, "bundle: a member name is not allowed")


def test_a_duplicate_member_name_is_refused(tmp_path: Path) -> None:
    path = write_archive(
        tmp_path / "b.tar.gz",
        MANIFEST,
        tar_member("a.yaml", b"[]\n"),
        tar_member("a.yaml", b"[]\n"),
    )
    reject_bundle(path, "bundle: a duplicate member name")


def test_the_manifest_must_be_first_and_the_signature_second(tmp_path: Path) -> None:
    first = write_archive(
        tmp_path / "1.tar.gz", tar_member("a.yaml", b"[]\n"), MANIFEST
    )
    reject_bundle(first, "bundle: manifest.yaml must be the first member")
    late = write_archive(
        tmp_path / "2.tar.gz",
        MANIFEST,
        tar_member("a.yaml", b"[]\n"),
        tar_member("manifest.yaml.sig", b"s"),
    )
    reject_bundle(late, "bundle: manifest.yaml.sig must be the second member")


def test_a_bad_checksum_a_wrong_magic_and_a_truncated_archive_are_refused(
    tmp_path: Path,
) -> None:
    broken = bytearray(tar_member("a.yaml", b"[]\n"))
    broken[0] = ord("b")
    reject_bundle(
        write_archive(tmp_path / "1.tar.gz", MANIFEST, bytes(broken)),
        "bundle: a malformed archive header",
    )
    gnu = tar_member("a.yaml", b"[]\n", magic=b"ustar ")
    reject_bundle(
        write_archive(tmp_path / "2.tar.gz", MANIFEST, gnu),
        "bundle: the archive is not in ustar format",
    )
    reject_bundle(
        write_archive(
            tmp_path / "3.tar.gz",
            MANIFEST,
            tar_member("a.yaml", b"[]\n"),
            terminate=False,
        ),
        "bundle: the archive is truncated",
    )


def test_data_after_the_end_of_the_archive_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "t.tar.gz"
    with gzip.GzipFile(path, "wb", mtime=0) as handle:
        handle.write(MANIFEST + END + b"junk")
    reject_bundle(path, "bundle: data after the end of the archive")


def test_a_file_that_is_not_gzip_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "x.tar.gz"
    path.write_bytes(b"not a gzip stream at all" * 100)
    with pytest.raises(ImportRejected, match="not a valid gzip stream"):
        read_all(path)


def test_the_member_count_is_capped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    caps = Caps(max_members=3, max_total_bytes=10**6)
    monkeypatch.setattr(load_module, "DEFINITIONS_CAPS", caps)
    parts = [MANIFEST, *(tar_member(f"k{i}.yaml", b"[]\n") for i in range(3))]
    path = write_archive(tmp_path / "b.tar.gz", *parts)
    with pytest.raises(ImportRejected) as caught:
        reader = open_bundle(path, caps)
        reader.head()
        list(reader.members())
    assert str(caught.value) == "bundle: more than 3 members"


def test_the_per_file_cap_counts_the_bytes_declared_and_read(tmp_path: Path) -> None:
    caps = Caps(max_members=10, max_total_bytes=10**6, max_file_bytes=100)
    path = write_archive(
        tmp_path / "b.tar.gz", MANIFEST, tar_member("a.yaml", b"x" * 101)
    )
    reader = open_bundle(path, caps)
    with pytest.raises(ImportRejected) as caught:
        reader.head()
        list(reader.members())
    assert str(caught.value) == "bundle: a member exceeds 100 bytes"
    directory = tmp_path / "dir"
    directory.mkdir()
    (directory / "manifest.yaml").write_bytes(b"m\n")
    (directory / "a.yaml").write_bytes(b"x" * 101)
    source = open_bundle(directory, caps)
    source.head()
    with pytest.raises(ImportRejected) as caught2:
        list(source.members())
    assert str(caught2.value) == "bundle: a member exceeds 100 bytes"


def zero_stream_archive(path: Path, members: int, size: int) -> Path:
    """An archive of ``members`` all-zero members of ``size`` bytes each, written in chunks."""
    compressor = zlib.compressobj(1, zlib.DEFLATED, 31)
    zeros = bytes(1 << 20)
    with path.open("wb") as handle:
        handle.write(compressor.compress(MANIFEST))
        for index in range(members):
            handle.write(compressor.compress(tar_header(f"k{index}.yaml", size)))
            remaining = size
            while remaining:
                step = min(remaining, len(zeros))
                handle.write(compressor.compress(zeros[:step]))
                remaining -= step
            handle.write(compressor.compress(bytes(-size % 512)))
        handle.write(compressor.compress(END))
        handle.write(compressor.flush())
    return path


def test_a_gzip_that_expands_past_the_total_cap_is_refused(tmp_path: Path) -> None:
    # Ten members of 60 MiB are each under the file cap and together over 512 MiB.
    path = zero_stream_archive(tmp_path / "bomb.tar.gz", 10, 60 * 1024 * 1024)
    assert path.stat().st_size < 5 * 1024 * 1024
    reader = open_bundle(path)
    reader.head()
    with pytest.raises(ImportRejected) as caught:
        list(reader.members())
    assert str(caught.value) == "bundle: more than 536870912 bytes uncompressed"
    reader.close()


def test_one_oversized_member_is_refused_without_reading_it(tmp_path: Path) -> None:
    path = zero_stream_archive(tmp_path / "big.tar.gz", 1, 600 * 1024 * 1024)
    reader = open_bundle(path)
    with pytest.raises(ImportRejected) as caught:
        reader.head()
        list(reader.members())
    assert str(caught.value) == "bundle: a member exceeds 67108864 bytes"
    reader.close()


# --- The directory reader ----------------------------------------------------------


def directory_with(tmp_path: Path, **files: bytes) -> Path:
    directory = tmp_path / "bundle"
    directory.mkdir(exist_ok=True)
    for name, data in files.items():
        (directory / name.replace("__", ".")).write_bytes(data)
    return directory


def test_a_directory_needs_a_manifest(tmp_path: Path) -> None:
    reject_bundle(
        directory_with(tmp_path, a__yaml=b"[]\n"), "bundle: manifest.yaml is missing"
    )


def test_a_symlink_member_in_a_directory_is_refused(tmp_path: Path) -> None:
    directory = directory_with(tmp_path, manifest__yaml=b"m\n")
    target = tmp_path / "outside.yaml"
    target.write_bytes(b"[]\n")
    (directory / "a.yaml").symlink_to(target)
    reject_bundle(directory, "bundle: a member is not a regular file")


def test_a_subdirectory_and_an_unexpected_name_in_a_directory_are_refused(
    tmp_path: Path,
) -> None:
    directory = directory_with(tmp_path, manifest__yaml=b"m\n")
    (directory / "sub").mkdir()
    reject_bundle(directory, "bundle: a member name is not allowed")
    (directory / "sub").rmdir()
    (directory / "a.yaml").mkdir()
    reject_bundle(directory, "bundle: a member is not a regular file")


def test_a_fifo_member_in_a_directory_is_refused(tmp_path: Path) -> None:
    directory = directory_with(tmp_path, manifest__yaml=b"m\n")
    os.mkfifo(directory / "a.yaml")
    reject_bundle(directory, "bundle: a member is not a regular file")


@contextlib.contextmanager
def _must_not_block(seconds: float = 5.0) -> Generator[None]:
    """Fail the test instead of hanging when the body blocks on a named pipe."""

    def give_up(signum: int, frame: object) -> None:
        raise AssertionError("the read blocked on a named pipe")

    previous = signal.signal(signal.SIGALRM, give_up)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def test_a_named_pipe_as_the_archive_is_refused_without_blocking(
    tmp_path: Path,
) -> None:
    pipe = tmp_path / "bundle.tar.gz"
    os.mkfifo(pipe)
    with _must_not_block(), pytest.raises(ImportRejected) as caught:
        open_bundle(pipe)
    assert str(caught.value) == "bundle: the source is not a regular file"


def test_a_member_swapped_for_a_named_pipe_after_the_check_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = directory_with(tmp_path, manifest__yaml=b"m\n")
    os.mkfifo(directory / "a.yaml")
    plain = tmp_path / "plain.yaml"
    plain.write_bytes(b"[]\n")
    real_stat = os.stat

    def looks_regular(
        path: Any, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        # The check sees a regular file; the open then meets the pipe.
        if dir_fd is not None and path == "a.yaml":
            return real_stat(plain)
        return real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(os, "stat", looks_regular)
    with _must_not_block():
        reject_bundle(directory, "bundle: a member is not a regular file")


def test_a_regular_member_is_read_in_blocking_mode(tmp_path: Path) -> None:
    directory = directory_with(tmp_path, manifest__yaml=b"m\n", a__yaml=b"[]\n")
    assert read_all(directory)["a.yaml"] == b"[]\n"


def test_a_symlink_as_the_bundle_directory_is_refused(tmp_path: Path) -> None:
    real = directory_with(tmp_path, manifest__yaml=b"m\n")
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(ImportRejected) as caught:
        open_bundle(link)
    assert str(caught.value) == "bundle: the source is a symbolic link"


def test_the_signature_member_is_capped_at_16_kib(tmp_path: Path) -> None:
    directory = directory_with(
        tmp_path, manifest__yaml=b"m\n", manifest__yaml__sig=b"s" * (16 * 1024 + 1)
    )
    reject_bundle(directory, "bundle: a member exceeds 16384 bytes")


def test_the_total_cap_counts_the_bytes_read_from_a_directory(tmp_path: Path) -> None:
    caps = Caps(max_members=10, max_total_bytes=10)
    directory = directory_with(tmp_path, manifest__yaml=b"m\n", a__yaml=b"x" * 20)
    reader = open_bundle(directory, caps)
    reader.head()
    with pytest.raises(ImportRejected) as caught:
        list(reader.members())
    assert str(caught.value) == "bundle: more than 10 bytes uncompressed"
