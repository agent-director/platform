"""SSHSIG verification, the trusted-keys file, and the test signer's format."""

import base64
import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sshsig_signer import (
    NAMESPACE,
    armor,
    authorized_key_line,
    generate_key,
    public_blob,
    sign,
    signature_blob,
    wire,
)

from agent_director_db.yamlio import ImportRejectCode, SignatureRejected
from agent_director_db.yamlio.signing import (
    TrustedKeys,
    fingerprint,
    load_trusted_keys,
    parse_trusted_keys,
    verify_manifest_signature,
)

FIXTURES = Path(__file__).parent / "fixtures" / "sshsig"
MANIFEST = b"format_version: 1\n"


def trusted_for(*keys: Ed25519PrivateKey) -> TrustedKeys:
    return parse_trusted_keys("".join(authorized_key_line(key) for key in keys))


def refuse(
    manifest: bytes, signature: bytes, trusted: TrustedKeys, message: str
) -> None:
    with pytest.raises(SignatureRejected) as caught:
        verify_manifest_signature(manifest, signature, trusted)
    assert str(caught.value) == f"signature: {message}"
    assert caught.value.code is ImportRejectCode.SIGNATURE_INVALID


# --- The fixture made by ssh-keygen ---------------------------------------------


def test_a_signature_made_by_ssh_keygen_verifies_without_the_tool() -> None:
    trusted = parse_trusted_keys((FIXTURES / "key.pub").read_text(encoding="utf-8"))
    signer = verify_manifest_signature(
        (FIXTURES / "manifest.yaml").read_bytes(),
        (FIXTURES / "manifest.yaml.sig").read_bytes(),
        trusted,
    )
    assert signer.fingerprint == "SHA256:Yw06epruQarQbgUwdeQzW+Je0LqVxM2ubwpLj1mmb5o"


def test_the_fixture_holds_no_private_key() -> None:
    names = sorted(path.name for path in FIXTURES.iterdir())
    assert names == ["key.pub", "manifest.yaml", "manifest.yaml.sig"]
    for path in FIXTURES.iterdir():
        assert b"PRIVATE" not in path.read_bytes()


def _skeleton(armored: bytes) -> bytes:
    """The signature blob with the key and signature bytes blanked."""
    lines = armored.decode("ascii").splitlines()
    blob = bytearray(base64.b64decode("".join(lines[1:-1])))
    # SSHSIG, version, then string(public key blob): the 32 key bytes sit at the end.
    key_offset = 6 + 4 + 4 + 4 + len(b"ssh-ed25519") + 4
    blob[key_offset : key_offset + 32] = bytes(32)
    blob[-64:] = bytes(64)
    return bytes(blob)


def test_the_test_signer_lays_out_the_same_bytes_as_ssh_keygen() -> None:
    made_by_tool = (FIXTURES / "manifest.yaml.sig").read_bytes()
    made_here = sign(generate_key(), (FIXTURES / "manifest.yaml").read_bytes())
    assert len(made_here) == len(made_by_tool)
    assert _skeleton(made_here) == _skeleton(made_by_tool)
    assert made_here.splitlines()[0] == made_by_tool.splitlines()[0]
    assert made_here.splitlines()[-1] == made_by_tool.splitlines()[-1]
    assert [len(line) for line in made_here.splitlines()] == [
        len(line) for line in made_by_tool.splitlines()
    ]


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs ssh-keygen")
def test_a_signature_made_by_ssh_keygen_now_verifies_with_the_python_verifier(
    tmp_path: Path,
) -> None:
    key = tmp_path / "throwaway"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        check=True,
        capture_output=True,
    )
    manifest = tmp_path / "manifest.yaml"
    manifest.write_bytes(MANIFEST)
    subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", NAMESPACE, str(manifest)],
        check=True,
        capture_output=True,
    )
    trusted = parse_trusted_keys(Path(f"{key}.pub").read_text(encoding="utf-8"))
    signer = verify_manifest_signature(
        MANIFEST, (tmp_path / "manifest.yaml.sig").read_bytes(), trusted
    )
    assert signer.fingerprint.startswith("SHA256:")
    other = armor(
        signature_blob(generate_key(), MANIFEST)
    )  # a different key is not trusted
    refuse(MANIFEST, other, trusted, "the signer is not trusted")


# --- The rejection matrix ----------------------------------------------------------


def test_a_signature_from_the_in_process_signer_verifies_with_either_hash() -> None:
    key = generate_key()
    trusted = trusted_for(key)
    for hash_name in ("sha256", "sha512"):
        signature = sign(key, MANIFEST, hash_name=hash_name)
        signer = verify_manifest_signature(MANIFEST, signature, trusted)
        assert signer.fingerprint == fingerprint(public_blob(key))


def test_a_valid_signature_over_a_tampered_manifest_is_refused() -> None:
    key = generate_key()
    refuse(
        MANIFEST + b"#",
        sign(key, MANIFEST),
        trusted_for(key),
        "the signature does not verify",
    )


def test_the_wrong_namespace_is_refused() -> None:
    key = generate_key()
    for namespace in ("agent-director-export@v2", "file", ""):
        refuse(
            MANIFEST,
            sign(key, MANIFEST, namespace=namespace),
            trusted_for(key),
            "wrong namespace",
        )


def test_an_untrusted_signer_is_refused() -> None:
    signer, other = generate_key(), generate_key()
    refuse(
        MANIFEST,
        sign(signer, MANIFEST),
        trusted_for(other),
        "the signer is not trusted",
    )


def test_truncated_armor_is_refused() -> None:
    key = generate_key()
    good = sign(key, MANIFEST)
    lines = good.decode("ascii").splitlines()
    cases = {
        "no end line": "\n".join(lines[:-1]).encode() + b"\n",
        "no begin line": "\n".join(lines[1:]).encode() + b"\n",
        "empty": b"",
        "no body": f"{lines[0]}\n{lines[-1]}\n".encode(),
        "blank line": "\n".join([lines[0], "", *lines[1:]]).encode() + b"\n",
        "trailing text": good + b"extra\n",
        "not base64": f"{lines[0]}\n!!!!\n{lines[-1]}\n".encode(),
        "padded line": "\n".join([lines[0], " " + lines[1], *lines[2:]]).encode()
        + b"\n",
        "non ascii": good.replace(b"A", "Ä".encode(), 1),
    }
    for reason, armored in cases.items():
        with pytest.raises(SignatureRejected) as caught:
            verify_manifest_signature(MANIFEST, armored, trusted_for(key))
        assert str(caught.value) == "signature: malformed armor", reason


def test_a_truncated_or_extended_blob_is_refused() -> None:
    key = generate_key()
    blob = signature_blob(key, MANIFEST)
    refuse(MANIFEST, armor(blob[:-1]), trusted_for(key), "truncated field")
    refuse(MANIFEST, armor(blob + b"\x00"), trusted_for(key), "trailing bytes")


def test_a_bad_magic_and_version_are_refused() -> None:
    key = generate_key()
    blob = signature_blob(key, MANIFEST)
    refuse(MANIFEST, armor(b"SSHSIX" + blob[6:]), trusted_for(key), "bad magic")
    refuse(
        MANIFEST,
        armor(blob[:6] + struct.pack(">I", 2) + blob[10:]),
        trusted_for(key),
        "unsupported version",
    )


def test_an_unsupported_hash_algorithm_is_refused() -> None:
    key = generate_key()
    blob = signature_blob(key, MANIFEST)
    swapped = blob.replace(wire(b"sha512"), wire(b"sha384"))
    refuse(MANIFEST, armor(swapped), trusted_for(key), "unsupported hash algorithm")


def test_a_signature_that_is_not_ed25519_or_the_wrong_length_is_refused() -> None:
    key = generate_key()
    trusted = trusted_for(key)
    not_ed25519 = signature_blob(
        key, MANIFEST, signature_field=wire(b"ssh-rsa") + wire(bytes(64))
    )
    refuse(
        MANIFEST,
        armor(not_ed25519),
        trusted,
        "the signature is not an ed25519 signature",
    )
    for length in (0, 63, 65):
        wrong = signature_blob(
            key,
            MANIFEST,
            signature_field=wire(b"ssh-ed25519") + wire(bytes(length)),
        )
        refuse(MANIFEST, armor(wrong), trusted, "the signature has the wrong length")
    trailing = signature_blob(
        key,
        MANIFEST,
        signature_field=wire(b"ssh-ed25519") + wire(bytes(64)) + b"\x00",
    )
    refuse(MANIFEST, armor(trailing), trusted, "trailing bytes")


def _non_ed25519_blob(public: bytes) -> bytes:
    return (
        b"SSHSIG"
        + struct.pack(">I", 1)
        + wire(public)
        + wire(NAMESPACE.encode())
        + wire(b"")
        + wire(b"sha512")
        + wire(wire(b"ssh-ed25519") + wire(bytes(64)))
    )


def test_an_embedded_key_that_is_not_in_the_trusted_set_is_refused_whatever_its_type() -> (
    None
):
    key = generate_key()
    rsa_like = wire(b"ssh-rsa") + wire(b"\x01") + wire(b"\x02")
    refuse(
        MANIFEST,
        armor(_non_ed25519_blob(rsa_like)),
        trusted_for(key),
        "the signer is not trusted",
    )


def test_random_length_fields_only_ever_raise_signature_rejected() -> None:
    key = generate_key()
    trusted = trusted_for(key)
    good = signature_blob(key, MANIFEST)

    @settings(
        max_examples=1500,
        deadline=None,
        database=None,
        suppress_health_check=list(HealthCheck),
    )
    @given(
        offset=st.integers(0, len(good) - 1),
        length=st.integers(0, 2**32 - 1),
        junk=st.binary(max_size=40),
        cut=st.integers(0, len(good)),
    )
    def run(offset: int, length: int, junk: bytes, cut: int) -> None:
        for blob in (
            good[:offset] + struct.pack(">I", length) + good[offset + 4 :],
            good[:offset] + junk + good[offset:],
            good[:cut],
            junk,
        ):
            for armored in (armor(blob), junk):
                try:
                    verify_manifest_signature(MANIFEST, armored, trusted)
                except SignatureRejected:
                    pass

    run()


# --- The trusted keys file ----------------------------------------------------------


def write_keys(path: Path, text: str, mode: int = 0o600) -> Path:
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


def test_the_trusted_keys_file_allows_comments_and_blank_lines(tmp_path: Path) -> None:
    key = generate_key()
    text = f"# trusted signers\n\n{authorized_key_line(key, 'ops laptop')}   \n# end\n"
    trusted = load_trusted_keys(write_keys(tmp_path / "keys", text))
    assert trusted.blobs == {public_blob(key)}


def test_an_empty_trusted_keys_file_is_refused(tmp_path: Path) -> None:
    for text in ("", "# only a comment\n", "\n\n"):
        with pytest.raises(SignatureRejected) as caught:
            load_trusted_keys(write_keys(tmp_path / "keys", text))
        assert str(caught.value) == "signature: the trusted keys file holds no key"


def test_an_rsa_line_in_the_trusted_keys_is_a_hard_error(tmp_path: Path) -> None:
    key = generate_key()
    text = authorized_key_line(key) + "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ test\n"
    with pytest.raises(SignatureRejected) as caught:
        load_trusted_keys(write_keys(tmp_path / "keys", text))
    assert (
        str(caught.value)
        == "signature: the trusted keys hold a line that is not an ed25519 key"
    )


def test_a_malformed_ed25519_line_is_a_hard_error(tmp_path: Path) -> None:
    for line in (
        "ssh-ed25519 !!!!\n",
        "ssh-ed25519\n",
        f"ssh-ed25519 {base64.b64encode(wire(b'ssh-ed25519') + wire(b'x')).decode()}\n",
    ):
        with pytest.raises(SignatureRejected):
            load_trusted_keys(write_keys(tmp_path / "keys", line))


def test_a_kubelet_style_symlink_layout_is_accepted(tmp_path: Path) -> None:
    mount = tmp_path / "secret"
    version = mount / "..2026_12_22_00_00_00.1"
    version.mkdir(parents=True)
    key = generate_key()
    write_keys(version / "trusted-keys", authorized_key_line(key), 0o440)
    (mount / "..data").symlink_to(version.name)
    (mount / "trusted-keys").symlink_to("..data/trusted-keys")
    trusted = load_trusted_keys(mount / "trusted-keys")
    assert trusted.blobs == {public_blob(key)}


def test_a_symlink_that_leaves_its_directory_is_refused(tmp_path: Path) -> None:
    (tmp_path / "outside").mkdir()
    outside = write_keys(
        tmp_path / "outside" / "keys", authorized_key_line(generate_key())
    )
    mount = tmp_path / "mount"
    mount.mkdir()
    (mount / "trusted-keys").symlink_to(outside)
    with pytest.raises(SignatureRejected) as caught:
        load_trusted_keys(mount / "trusted-keys")
    assert (
        str(caught.value)
        == "signature: the trusted keys file is unusable (a link leaves its directory)"
    )


def test_a_symlink_to_a_sibling_directory_is_refused(tmp_path: Path) -> None:
    mount = tmp_path / "mount"
    sibling = tmp_path / "mount-sibling"
    mount.mkdir()
    sibling.mkdir()
    write_keys(sibling / "keys", authorized_key_line(generate_key()))
    (mount / "keys").symlink_to(sibling / "keys")
    with pytest.raises(SignatureRejected, match="a link leaves its directory"):
        load_trusted_keys(mount / "keys")


def test_a_parent_step_after_a_symlink_is_taken_from_the_link_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "real" / "sub").mkdir(parents=True)
    (tmp_path / "link").symlink_to("real/sub")
    key = generate_key()
    write_keys(tmp_path / "real" / "keys", authorized_key_line(key))
    path = tmp_path / "link" / ".." / "keys"
    assert load_trusted_keys(path).blobs == {public_blob(key)}
    # A file where the collapsed path points is not the one the path names.
    write_keys(tmp_path / "keys", authorized_key_line(generate_key()))
    assert load_trusted_keys(path).blobs == {public_blob(key)}
    monkeypatch.chdir(tmp_path)
    assert load_trusted_keys(Path("link/../keys")).blobs == {public_blob(key)}


@pytest.mark.parametrize("step", ["link", "absent"])
def test_a_parent_step_does_not_hide_a_link_that_leaves_its_directory(
    step: str, tmp_path: Path
) -> None:
    mount = tmp_path / "mount"
    (mount / "sub").mkdir(parents=True)
    (mount / "link").symlink_to("sub")
    outside = write_keys(tmp_path / "outside", authorized_key_line(generate_key()))
    (mount / "keys").symlink_to(outside)
    with pytest.raises(SignatureRejected, match="a link leaves its directory"):
        load_trusted_keys(mount / step / ".." / "keys")


@pytest.mark.parametrize("target", ["real/missing", "real/file"])
@pytest.mark.parametrize("through_file_link", [False, True])
def test_a_parent_step_after_a_link_to_no_directory_is_refused(
    target: str, through_file_link: bool, tmp_path: Path
) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "file").touch()
    (tmp_path / "link").symlink_to(target)
    write_keys(tmp_path / "real" / "keys", authorized_key_line(generate_key()))
    path = tmp_path / "link" / ".." / "keys"
    if through_file_link:
        path = tmp_path / "keys"
        path.symlink_to("link/../keys")
    with pytest.raises(OSError):
        path.read_bytes()
    with pytest.raises(SignatureRejected, match="it cannot be opened"):
        load_trusted_keys(path)


def test_a_group_or_world_writable_file_is_refused(tmp_path: Path) -> None:
    text = authorized_key_line(generate_key())
    for mode in (0o666, 0o662, 0o620, 0o646):
        with pytest.raises(SignatureRejected) as caught:
            load_trusted_keys(write_keys(tmp_path / "keys", text, mode))
        assert (
            str(caught.value)
            == "signature: the trusted keys file is unusable (it is writable by group or others)"
        )
    assert load_trusted_keys(write_keys(tmp_path / "keys", text, 0o644)).blobs


def test_a_file_owned_by_another_user_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_keys(tmp_path / "keys", authorized_key_line(generate_key()))
    monkeypatch.setattr(os, "getuid", lambda: os.stat(path).st_uid + 1)
    with pytest.raises(SignatureRejected) as caught:
        load_trusted_keys(path)
    assert (
        str(caught.value)
        == "signature: the trusted keys file is unusable (it is owned by another user)"
    )


def test_a_root_owned_file_is_accepted_as_kubelet_writes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_keys(tmp_path / "keys", authorized_key_line(generate_key()), 0o440)
    real_fstat = os.fstat

    def as_root(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        values = list(info)
        values[4] = 0
        return os.stat_result(values)

    monkeypatch.setattr(os, "fstat", as_root)
    monkeypatch.setattr(os, "getuid", lambda: 4242)
    assert load_trusted_keys(path).blobs


def test_a_missing_or_irregular_trusted_keys_path_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SignatureRejected, match="it cannot be opened"):
        load_trusted_keys(tmp_path / "absent")
    (tmp_path / "dir").mkdir()
    with pytest.raises(SignatureRejected, match="it is not a regular file"):
        load_trusted_keys(tmp_path / "dir")
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    fifo.chmod(0o600)
    # A FIFO would block on open; the check must fail first or be refused.
    with pytest.raises(SignatureRejected):
        load_trusted_keys(fifo)


def test_a_binary_trusted_keys_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "keys"
    path.write_bytes(b"\xff\xfe\x00")
    path.chmod(0o600)
    with pytest.raises(SignatureRejected, match="it is not text"):
        load_trusted_keys(path)
