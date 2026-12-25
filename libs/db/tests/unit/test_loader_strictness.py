"""Loader and archive strictness: numbers, directives, octal header fields, laziness."""

from pathlib import Path

import pytest
from _bundle_support import MANIFEST, tar_header, tar_member, write_archive

from agent_director_db.yamlio import ImportRejected, load
from agent_director_db.yamlio.load import RECORDS_CAPS, load_document, open_bundle


def _with_field(block: bytes, start: int, end: int, value: bytes) -> bytes:
    """Replace one header field and write a checksum that matches the result."""
    changed = bytearray(block)
    changed[start:end] = value.ljust(end - start, b"\x00")
    changed[148:156] = b" " * 8
    changed[148:156] = f"{sum(changed):06o}\x00 ".encode()
    return bytes(changed)


def _rejects(data: bytes, message: str) -> None:
    with pytest.raises(ImportRejected) as caught:
        load_document(data)
    assert str(caught.value) == message
    assert caught.value.code.value == "invalid"


@pytest.mark.parametrize(
    "scalar", ["9" * 4400, "0x" + "f" * 5000, "0o" + "7" * 5000, "-" + "9" * 4400]
)
def test_an_integer_too_large_to_convert_is_a_typed_refusal(scalar: str) -> None:
    with pytest.raises(ImportRejected) as caught:
        load_document(("- " + scalar + "\n").encode())
    assert str(caught.value) == "yaml: a number is too large"
    assert caught.value.code.value == "invalid"
    assert scalar[:20] not in str(caught.value)


def test_a_decimal_integer_over_the_limit_is_refused_and_one_under_it_loads() -> None:
    _rejects(("- " + "9" * 4400 + "\n").encode(), "yaml: a number is too large")
    assert load_document(("- " + "9" * 4000 + "\n").encode()) == [int("9" * 4000)]


@pytest.mark.parametrize("escape", [r"\U00110000", r"\UFFFFFFFF"])
def test_an_escape_that_names_no_character_is_a_typed_refusal(escape: str) -> None:
    _rejects(f'value: "{escape}"\n'.encode(), "yaml: malformed document")


@pytest.mark.parametrize(
    "date", ["2026-13-45", "2026-02-30", "2026-01-01T99:00:00Z", "2026-01-01"]
)
def test_a_date_is_refused_as_a_type_whether_or_not_it_exists(date: str) -> None:
    _rejects(f"- {date}\n".encode(), "yaml: a value of an unsupported type")


def test_a_directory_listing_stops_at_the_most_members_a_bundle_can_have(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    limit = RECORDS_CAPS.max_members
    for index in range(limit + 50):
        (tmp_path / f"k{index}.yaml").touch()
    (tmp_path / "manifest.yaml").write_bytes(MANIFEST)
    looked_at: list[str] = []
    real = load._check_name

    def counting(name: str) -> None:
        looked_at.append(name)
        real(name)

    monkeypatch.setattr(load, "_check_name", counting)
    reader = open_bundle(tmp_path)
    with pytest.raises(ImportRejected) as caught:
        reader.head()
    reader.close()
    assert str(caught.value) == f"bundle: more than {limit} members"
    assert len(looked_at) <= limit


def test_only_a_yaml_1_2_directive_is_accepted() -> None:
    _rejects(b"%YAML 1.1\n---\n- on\n", "yaml: only YAML 1.2 is accepted")
    _rejects(b"%YAML 1.0\n---\n- on\n", "yaml: only YAML 1.2 is accepted")
    assert load_document(b"%YAML 1.2\n---\n- on\n") == ["on"]


def test_on_and_its_relatives_are_not_coerced_without_a_directive() -> None:
    assert load_document(b"- on\n- off\n- yes\n- no\n- y\n- n\n") == [
        "on",
        "off",
        "yes",
        "no",
        "y",
        "n",
    ]


def test_a_tag_directive_is_refused() -> None:
    with pytest.raises(ImportRejected):
        load_document(b"%TAG !e! tag:example.com,2026:\n---\n- !e!x a\n")


def _archive_with(tmp_path: Path, header: bytes) -> Path:
    return write_archive(tmp_path / "t.tar.gz", MANIFEST, header, terminate=False)


@pytest.mark.parametrize(
    "field",
    [
        (124, 136, b"0_0"),
        (124, 136, b"-0000000001"),
        (124, 136, b"+7"),
        (124, 136, b"1 2"),
        (124, 136, b"8"),
    ],
    ids=["underscore", "negative", "plus", "inner-space", "non-octal"],
)
def test_a_size_that_is_not_plain_octal_is_refused_without_reading_on(
    field: tuple[int, int, bytes], tmp_path: Path
) -> None:
    header = _with_field(tar_header("a.yaml", 3), *field)
    reader = open_bundle(_archive_with(tmp_path, header))
    try:
        # The refusal comes from the header alone: the stream ends right after it.
        with pytest.raises(ImportRejected) as caught:
            reader.head()
            list(reader.members())
        assert str(caught.value) == "bundle: a malformed archive header"
    finally:
        reader.close()


def test_a_checksum_that_is_not_plain_octal_is_refused(tmp_path: Path) -> None:
    block = bytearray(tar_header("a.yaml", 3))
    block[148:156] = b"0_00000\x00"
    reader = open_bundle(_archive_with(tmp_path, bytes(block)))
    try:
        with pytest.raises(ImportRejected) as caught:
            reader.head()
            list(reader.members())
        assert str(caught.value) == "bundle: a malformed archive header"
    finally:
        reader.close()


def test_bytes_after_the_name_terminator_are_refused(tmp_path: Path) -> None:
    block = bytearray(tar_header("a.yaml", 0))
    block[10:17] = b"../evil"
    block[148:156] = b" " * 8
    block[148:156] = f"{sum(block):06o}\x00 ".encode()
    reader = open_bundle(_archive_with(tmp_path, bytes(block)))
    try:
        with pytest.raises(ImportRejected) as caught:
            reader.head()
            list(reader.members())
        assert str(caught.value) == "bundle: a member name is not allowed"
    finally:
        reader.close()


def test_an_unsigned_archive_leaves_the_second_member_unread_after_head(
    tmp_path: Path,
) -> None:
    # The second header promises 100 bytes the stream does not hold: head() must
    # not read them, and members() is where the truncation shows.
    archive = write_archive(
        tmp_path / "t.tar.gz", MANIFEST, tar_header("a.yaml", 100), terminate=False
    )
    reader = open_bundle(archive)
    try:
        manifest, signature = reader.head()
        assert (manifest, signature) == (b"m\n", None)
        with pytest.raises(ImportRejected) as caught:
            list(reader.members())
        assert str(caught.value) == "bundle: the archive is truncated"
    finally:
        reader.close()


def test_a_signed_archive_still_returns_its_signature(tmp_path: Path) -> None:
    archive = write_archive(
        tmp_path / "t.tar.gz",
        MANIFEST,
        tar_member("manifest.yaml.sig", b"sig"),
        tar_member("a.yaml", b"[]\n"),
    )
    reader = open_bundle(archive)
    try:
        assert reader.head() == (b"m\n", b"sig")
        assert dict(reader.members()) == {"a.yaml": b"[]\n"}
    finally:
        reader.close()
