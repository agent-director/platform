"""Helpers that build tar archives byte by byte for the bundle reader tests."""

import gzip
from pathlib import Path
from typing import Any

END = bytes(1024)


def tar_header(
    name: str,
    size: int,
    kind: bytes = b"0",
    *,
    magic: bytes = b"ustar\x00",
    prefix: bytes = b"",
) -> bytes:
    block = bytearray(512)
    block[0 : len(name)] = name.encode()
    block[100:108] = b"0000644\x00"
    block[108:116] = b"0000000\x00"
    block[116:124] = b"0000000\x00"
    block[124:136] = f"{size:011o}".encode() + b"\x00"
    block[136:148] = b"00000000000\x00"
    block[148:156] = b" " * 8
    block[156:157] = kind
    block[257:263] = magic
    block[263:265] = b"00"
    block[345 : 345 + len(prefix)] = prefix
    checksum = sum(block)
    block[148:156] = f"{checksum:06o}\x00 ".encode()
    return bytes(block)


def tar_member(name: str, data: bytes, **kwargs: Any) -> bytes:
    padded = data + bytes(-len(data) % 512)
    return tar_header(name, len(data), **kwargs) + padded


def write_archive(path: Path, *parts: bytes, terminate: bool = True) -> Path:
    body = b"".join(parts)
    if terminate:
        body += END
        body += bytes(-len(body) % 10240)
    with gzip.GzipFile(path, "wb", mtime=0) as handle:
        handle.write(body)
    return path


MANIFEST = tar_member("manifest.yaml", b"m\n")
