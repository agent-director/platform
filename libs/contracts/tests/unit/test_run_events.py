"""Tests for the run event payloads and the scrubbing of error text.

A sample that a secret scanner would report is assembled at runtime, so that the
scanner finds none in the source.
"""

import json
import random
import re
import string
import time
import tracemalloc
import unicodedata
from collections.abc import Callable
from typing import Annotated, Any, cast, get_args
from urllib.parse import quote

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import (
    BaseModel,
    ConfigDict,
    JsonValue,
    StringConstraints,
    ValidationError,
    create_model,
)

from contracts import run_events
from contracts.definitions import (
    _INVALID_CHARACTER,
    _SECRET_VALUE_PATTERNS,
    GuardedModel,
    KindName,
    Name,
    Slug,
    is_forbidden_key,
    scan_secret_values,
)
from contracts.run_events import (
    MAX_MESSAGE_CHARS,
    MAX_RUN_DEFINITIONS,
    RUN_EVENT_PAYLOADS,
    RunDefinitionRef,
    RunError,
    RunErrorCode,
    RunErrorDefinition,
    RunEventType,
    RunFailedPayload,
    RunRefusedPayload,
    RunStartedPayload,
    scrub_message,
)

# Secret-shaped strings, built at runtime


def _github(letter: str = "p") -> str:
    return "gh" + letter + "_" + "aB3" * 12


def _github_installation() -> str:
    """The long GitHub App token: an app id and a JWT after the prefix."""
    return (
        "gh" + "s_" + "1234567" + "_" + "ey" + "J" + "hbGciOiJSUzI1NiJ9" + "."
        "ey" + "J" + "pc3MiOiJnaCJ9" + "." + "q-_" * 14
    )


def _aws(prefix: str = "AK" + "IA") -> str:
    return prefix + "ABCDEFGH12345678"


def _sk() -> str:
    return "s" + "k-" + "a1" * 12


def _slack(letter: str = "b") -> str:
    return "xo" + "x" + letter + "-" + "1" * 10 + "-" + "aB3" * 4


def _fine_grained() -> str:
    return "github" + "_pat_" + "A" * 22


def _google() -> str:
    return "AI" + "za" + "S-_" * 12


def _jwt() -> str:
    return "ey" + "J" + "hbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9" + ".e30.c2-_ln"


def _pem(kind: str = "RSA ") -> str:
    return "-----BEGIN " + kind + "PRIVATE KEY-----"


def _pem_end(kind: str = "RSA ") -> str:
    return "-----END " + kind + "PRIVATE KEY-----"


_PW = "S3cret" + "Pw"
_PASSWORD = "pass" + "word"
_SECRET = "sec" + "ret"
_API_KEY = "api" + "_key"
_TOKEN = "tok" + "en"
_HEX = "0123456789abcdef" * 2 + "01234567"
_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
_DIGEST = "@sha256:" + "a" * 64
_ID_BODY = "a" + "1" * 23
_MAC = "key-1.a:" + "0123456789abcdef" * 4


class _Text(GuardedModel):
    text: str


def _assign(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


def _assert_clean(text: str) -> None:
    """A scrubbed text must pass every check that a stored string passes."""
    assert len(text) <= MAX_MESSAGE_CHARS
    scan_secret_values(text)
    assert _Text(text=text).text == text
    assert _INVALID_CHARACTER.search(text) is None


# scrub_message: exact results

_GH = _github()
# The base64 of JSON, which can hold `+` and `/`.
_B64_JSON = "ey" + "J" + "a" * 20 + "+" + _PW + "/" + "b" * 6 + "=="
_SCRUB_CASES: dict[str, tuple[str, str]] = {
    "installation-token": (
        f"fatal: bad token {_github_installation()}",
        "fatal: bad token [removed]",
    ),
    "nul-after-token": (f"GH_TOKEN={_GH}\0MY_VAR=1", "GH_TOKEN=[removed]"),
    "nul-after-aws-key": (
        f"AWS_ACCESS_KEY_ID={_aws()}\0AWS_REGION=x",
        "AWS_ACCESS_KEY_ID=[removed]",
    ),
    "nul-before-token": (f"x\0{_GH}", "x[removed]"),
    "colour-between-word-and-sk": (f"x\x1b[0m{_sk()}", "x[removed]"),
    "colour-around-token": (f"\x1b[01;31m\x1b[K{_GH}\x1b[m\x1b[K", "[removed]"),
    "percent-encoded-neighbours": (
        f"token%3D{_GH}&x",
        "token%3D[removed]",
    ),
    "percent-encoded-quotes": (f"%22{_GH}%22", "%22[removed]%22"),
    "escaped-quote-before": (f"\\x22{_GH}", "\\x22[removed]"),
    "underscore-after": (f"{_GH}_x", "[removed]"),
    "letter-after-aws-key": (f"{_aws()}x", "[removed]"),
    "aws-key-pair": (f"--user {_aws()}:{_PW}/+x end", "--user [removed] end"),
    "id-and-secret-that-starts-with-a-sign": (f"{_aws()}:_{_PW} end", "[removed] end"),
    "id-and-secret-after-two-colons": (f"{_aws()}::{_PW} end", "[removed] end"),
    "token-with-a-colour-code-before-a-dash": (
        "using s" + f"k\x1b[0m-proj-{_PW}8Kd3Tn5Yb2_{_TOKEN} end",
        "using [removed] [removed]",
    ),
    "token-with-a-flag-and-a-colour-code-inside": (
        "using s" + f"k-{_PW}-{_TOKEN}\x1b[0m" + "a1" * 12,
        "using [removed]",
    ),
    "token-before-a-split-name": (
        f"{_aws()}-to\x1b[0mken: {_PW}",
        "[removed]: [removed]",
    ),
    "token-before-a-split-key-header": (
        f"{_GH}-----BEGIN \x1b[0mPRIVATE KEY-----\n{_BODY}",
        "[removed][removed]",
    ),
    "age-key-with-colour-codes": (
        "x AGE\x1b[0m-" + "SECRET\x1b[0m-KEY-1" + "QPZRY9X8" * 7,
        "x [removed]",
    ),
    "aws-key-pair-with-a-colour-code": (
        f"--user {_aws()}:\x1b[0m{_PW} end",
        "--user [removed] end",
    ),
    "text-after-a-token-and-a-tilde": (f"{_GH}~{_PW} end", "[removed] end"),
    "token-before-a-reason": (f"token {_GH}: not found", "token [removed]: not found"),
    "tailscale-key": (
        "key ts" + f"key-auth-{_PW}CNTRL-{_PW}{_PW} end",
        "key [removed] end",
    ),
    "headscale-key": ("key hs" + f"key-auth-{_PW}{_PW}{_PW} end", "key [removed] end"),
    "age-secret-key": (
        "identity AGE-" + "SECRET-KEY-1" + "QPZRY9X8" * 7,
        "identity [removed]",
    ),
    "escaped-tab-before-sk": ("\\t" + _sk(), "\\t[removed]"),
    "percent-encoded-comma-before-sk": ("%2C" + _sk(), "%2C[removed]"),
    "token-inside-another-token": (
        "x s" + "k-ab" + _aws() + _PW + "." + _PW + " end",
        "x [removed] end",
    ),
    "colour-before-and-inside-a-token": (
        "key\x1b[31m" + _sk()[:7] + "\x1b[0m" + _sk()[7:] + " end",
        "key[removed] end",
    ),
    "escaped-slash-after-a-hidden-character": (
        f"{_jwt()}\0ab\\/{_PW} end",
        "[removed] end",
    ),
    "control-inside": (_GH[:8] + "\x01" + _GH[8:], "[removed]"),
    "colour-inside": (_GH[:8] + "\x1b[0m" + _GH[8:], "[removed]"),
    "hidden-character-late-in-a-token": (
        f"{_sk()}\u200b{_PW}\xad{_PW} end",
        "[removed] end",
    ),
    "colour-late-in-a-token": (f"{_jwt()}\x1b[0m{_PW}.{_PW}", "[removed]"),
    "percent-encoded-quote-before-sk": ("%22" + _sk(), "%22[removed]"),
    "query-with-key": (
        f"Client error '401 Unauthorized' for url 'https://api.example.com/v1?key={_PW}'",
        "Client error '401 Unauthorized' for url 'https://api.example.com/v1?[removed]'",
    ),
    "presigned-url": (
        "https://bucket.example.com/k?X-Amz-Credential=c&X-Amz-Signature=deadbeef",
        "https://bucket.example.com/k?[removed]",
    ),
    "query-with-two-question-marks": (
        f"https://h/x?key={_PW}&next=/a?b=1",
        "https://h/x?[removed]",
    ),
    "hidden-character-in-a-name-in-a-query": (
        f"https://h/x?pass\u200bword=a {_PW}",
        "https://h/x?[removed]",
    ),
    "kept-url-without-a-query": (
        "see https://example.com/list ok",
        "see https://example.com/list ok",
    ),
    "bearer-header": (
        f"Illegal header value b'Bearer {_PW}0123456789\\n'",
        "Illegal header value b'Bearer [removed]",
    ),
    "quoted-key-in-mapping": (
        "Invalid type for parameter Body, value: {'" + _PASSWORD + f"': '{_PW}'}}",
        "Invalid type for parameter Body, value: {'password': [removed]",
    ),
    "escaped-json-key": (
        '\\"to' + 'ken\\": \\"abc\\" next',
        '\\"token\\": [removed]',
    ),
    "query-without-scheme": (
        f"Max retries exceeded with url: /x?api_key={_PW}",
        "Max retries exceeded with url: /x?[removed]",
    ),
    "aws-secret-in-env": (
        f"aws_secret_access_key={_PW}",
        "aws_secret_access_key=[removed]",
    ),
    "postgres-password-in-env": (
        "PG" + _PASSWORD.upper() + "=" + _PW,
        "PGPASSWORD=[removed]",
    ),
    "base64-json-with-plus-and-slash": (
        f'".dockerconfigjson": "{_B64_JSON}"',
        '".dockerconfigjson": "[removed]"',
    ),
    "github-token-then-more-value": (
        f"{_PASSWORD}={_GH}/+{_PW}",
        f"{_PASSWORD}=[removed]",
    ),
    "bearer-github-token-then-more-value": (
        f"Bearer {_GH}/+{_PW}",
        "Bearer [removed]",
    ),
    "aws-secret-with-blanks": (
        f"aws_secret_access_key = {_PW}",
        "aws_secret_access_key = [removed]",
    ),
    "double-sign": (f"{_TOKEN} == {_PW}", f"{_TOKEN} == [removed]"),
    "quoted-name-with-blanks": (
        f'"{_PASSWORD}" = "{_PW}"',
        f'"{_PASSWORD}" = [removed]',
    ),
    "quoted-name-with-arrow": (
        f'"{_PASSWORD}" => "{_PW}"',
        f'"{_PASSWORD}" => [removed]',
    ),
    "quoted-name-with-wide-gaps": (
        f'"{_PASSWORD}"    :    "{_PW}"',
        f'"{_PASSWORD}"    :    [removed]',
    ),
    "json-inside-json": (
        f'{{\\\\\\"{_PASSWORD}\\\\\\":\\\\\\"{_PW}\\\\\\"}}',
        '{\\\\\\"password\\\\\\":[removed]',
    ),
    "authorization-token": (
        f"> Authorization: token {_HEX}",
        "> Authorization: [removed]",
    ),
    "authorization-short-bearer": (
        f"Authorization: Bearer {_PW}",
        "Authorization: [removed]",
    ),
    "authorization-in-mapping": (
        f"{{'Authorization': 'token {_HEX}'}}",
        "{'Authorization': [removed]",
    ),
    "compound-name-with-colon": (
        f"db_{_PASSWORD}: {_PW}",
        f"db_{_PASSWORD}: [removed]",
    ),
    "name-with-many-blanks": (
        f"{_PASSWORD}{' ' * 100}= {_PW}",
        f"{_PASSWORD}{' ' * 100}= [removed]",
    ),
    "name-with-three-signs": (f"{_PASSWORD}==={_PW}", f"{_PASSWORD}===[removed]"),
    "header-name-with-api-key": (f"X-Api-Key: {_PW}", "X-Api-Key: [removed]"),
    "end-line-only": (
        f"before\n{_BODY}\n{_BODY}\n{_pem_end()}\nafter",
        "[removed]",
    ),
    "end-line-only-without-a-key-type": (
        f"{_BODY}\n{_pem_end('')}\nafter",
        "[removed]",
    ),
    "end-line-spaced-and-lowercase": (
        f"{_BODY}\n---- end ssh2 encrypted private key ----\nafter",
        "[removed]",
    ),
    "key-header-without-a-key-type": (f"x {_pem('')}\n{_BODY}", "x [removed]"),
    "whole-key-block": (
        f"before\n{_pem()}\n{_BODY}\n{_pem_end()}\nafter",
        "before\n[removed]",
    ),
    "end-line-after-a-name-and-before-its-value": (
        '{"credentials": {"key": "' + _BODY + _pem_end("") + '", "value": "' + _PW,
        "[removed]",
    ),
    "end-line-after-a-header-with-a-hidden-character": (
        f"x -----BEGIN PRIVATE\u200b KEY-----\n{_BODY}\n{_pem_end('')}\n{_PW}",
        "x [removed]",
    ),
    "end-line-directly-after-a-flag": (f"--{_TOKEN}\0{_pem_end()}", "[removed]"),
    "end-line-after-a-flag": (
        f"{_BODY} --{_TOKEN}\0{_pem_end()}",
        "[removed]",
    ),
    "end-line-with-nested-colour-codes-after-a-flag": (
        f"{_BODY} --{_TOKEN}\0" + _pem_end("\\e[\\e[0m0m"),
        "[removed]",
    ),
    "end-line-with-nested-colour-codes": (
        f"{_BODY}\n{_TOKEN}: " + _pem_end("\\e[\\e[0m0m"),
        "[removed]",
    ),
    "end-line-before-a-header": (f"{_BODY}\n{_pem_end()}\nx\n{_pem()}", "[removed]"),
    "key-header-spaced-and-lowercase": (
        "x ---- begin ssh2 encrypted private key ----\nabc",
        "x [removed]",
    ),
    "key-header-pgp": (_pem("PGP ")[:-5] + " BLOCK-----\nabc", "[removed]"),
    "key-header-split-by-hidden-character": (
        "-----BEGIN RSA PRIVATE\u200b KEY-----\nabc",
        "[removed]",
    ),
    "message-that-is-a-url": (f"postgresql://user:{_PW}@host", "[removed]"),
    "password-with-separators": (
        "fail postgresql://u:p/a?b#c@@d@host/db end",
        "fail [removed] end",
    ),
    "quoted-url-in-an-environment": (
        f"SECRET='x://u:p@h' TOKEN='a {_PW}'",
        "SECRET=[removed]",
    ),
    "compact-json-after-a-url": (
        f'{{"db_url":"postgres://u:p@h/db","n":1,"{_PASSWORD}":"a {_PW}"}}',
        '{"db_url":"[removed]',
    ),
    "escaped-compact-json-after-a-url": (
        '{\\"url\\":\\"x://u:p@h\\",\\"token\\":\\"b ' + _PW + '\\"}',
        '{\\"url\\":\\"[removed]',
    ),
    "ruby-hash": (
        f'{{:{_PASSWORD} => "a {_PW}"}}',
        "{:password => [removed]",
    ),
    "ruby-hash-without-blanks": (
        f'{{:{_PASSWORD}=>"a {_PW}", :x=>1}}',
        "{:password=>[removed]",
    ),
    "compound-colon-without-a-blank": (f"db_password:{_PW}", "db_password:[removed]"),
    "fine-grained-token-after-an-underscore": (
        "x_github" + "_pat_" + "a1B2" * 6,
        "x_[removed]",
    ),
    "quote-after-an-at-sign-in-userinfo": (
        "postgresql://app@srv:pa'" + _PW + "@h/db",
        "[removed]",
    ),
    "quoted-url-with-a-quote-in-the-password": (
        "url='postgresql://app@srv:pa\"" + _PW + "@h/db', x=1",
        "url='[removed]",
    ),
    "assignment-in-a-string-in-compact-json": (
        f'{{"dsn":"host=h {_PASSWORD}=abc","{_PASSWORD}":"my {_PW}"}}',
        '{"dsn":"host=h password=[removed]',
    ),
    "bearer-with-a-bar": ("Bearer 12|" + "s" * 24, "Bearer [removed]"),
    "token-that-a-split-code-splits-across-the-cut": (
        "x" * 480 + " " + _GH[:16] + "\\\0e[0m" + _GH[16:],
        "x" * 480 + " [removed]",
    ),
    "token-that-nested-codes-split-across-the-cut": (
        "x" * 480 + " " + _GH[:16] + "\\e[\\e[0m0m" + _GH[16:],
        "x" * 480 + " [removed]",
    ),
    "token-that-hidden-characters-split-across-the-cut": (
        "x" * 480 + " " + _GH[:8] + "\0" + _GH[8:],
        "x" * 480 + " [removed]",
    ),
    "quoted-url-before-a-sentence": (
        f"Invalid {_SECRET}='redis://u:p@h/0'. Check token='{_PW}'",
        f"Invalid {_SECRET}=[removed]",
    ),
    "quoted-url-without-a-name-before-a-sentence": (
        f"Cannot open 'redis://u:p@h/0'. Check token='a {_PW}'",
        "Cannot open '[removed]'. Check token=[removed]",
    ),
    "url-with-a-name-after-it": (
        f'url=x://u:p@h/db,{_PASSWORD}="a {_PW}"',
        "url=[removed]",
    ),
    "url-error-keeps-its-reason": (
        f"cannot reach postgres://u:{_PW}@h/db: connection refused",
        "cannot reach [removed]: connection refused",
    ),
    "assignment-of-an-object": (
        f'DB_{_SECRET.upper()}={{"username":"app","value":"{_PW}"}}',
        f"DB_{_SECRET.upper()}=[removed]",
    ),
    "assignment-in-shell-quotes": (
        f"{_PASSWORD}='a'\"'\"'{_PW}'",
        f"{_PASSWORD}=[removed]",
    ),
    "dsn-with-an-apostrophe-and-a-name": (
        f"postgres://u:{_PW}'x&pwd=z@h/db: refused",
        "[removed]",
    ),
    "pydantic-error": (
        f"1 validation error for X\\napi_key\\n  Input should be 1 [input_value='{_PW}']",
        "1 validation error for X\\napi_key\\n  Input should be 1 [input_value=[removed]",
    ),
    "docker-configuration": (
        '{"auths":{"ghcr.io":{"auth":"' + _PW + '"}}}',
        '{"auths":{"ghcr.io":{"auth":[removed]',
    ),
    "escaped-docker-configuration": (
        '{\\"auth\\": \\"' + _PW + '\\"}',
        '{\\"auth\\": [removed]',
    ),
    "quoted-input-with-an-equals-sign": (
        f"'input' = '{_PW}'",
        "'input' = [removed]",
    ),
    "quoted-auth-with-an-equals-sign": (
        f'"auth" = "{_PW}"',
        '"auth" = [removed]',
    ),
    "docker-configuration-in-python": (f"{{'auth': '{_PW}'}}", "{'auth': [removed]"),
    "pydantic-error-as-data": (
        f"[{{'type': 'int', 'loc': ('api_key',), 'input': '{_PW}'}}]",
        "[{'type': 'int', 'loc': ('api_key',), 'input': [removed]",
    ),
    "kept-command-with-auth": (
        "Command '['gh', 'auth', 'status']' returned 1",
        "Command '['gh', 'auth', 'status']' returned 1",
    ),
    "kept-quoted-word-that-ends-in-auth": ('"oauth": "off"', '"oauth": "off"'),
    "kept-name-before-a-comma-and-a-quoted-word": (
        f'bad {_TOKEN}, "x" expected',
        f'bad {_TOKEN}, "x" expected',
    ),
    "bearer-before-a-nul-one-character-short": (
        "Bearer\0" + "a" * 15,
        "Bearer" + "a" * 15,
    ),
    "kept-name-before-a-colour-code-and-a-long-word": (
        f"bad {_TOKEN}\x1b[0m-" + "a" * 20 + " ok",
        f"bad {_TOKEN}-" + "a" * 20 + " ok",
    ),
    "kept-auth-prose": ("auth: failed", "auth: failed"),
    "nested-credentials-object": (
        '{"credentials": {"value": "' + _PW + '"}}',
        '{"credentials": [removed]',
    ),
    "indented-object": (
        '{\n  "credentials": {\n    "value": "' + _PW + '"\n  }\n}',
        '{\n  "credentials": [removed]',
    ),
    "yaml-mapping": (f"credentials:\n  value: {_PW}", "credentials:[removed]"),
    "yaml-block": (f"db_{_PASSWORD}: |\n  {_PW}", f"db_{_PASSWORD}: [removed]"),
    "camel-case-name": (f"clientSecret: {_PW}", "clientSecret: [removed]"),
    "value-over-two-lines": (f'{_PASSWORD}="a\n{_PW}"', f"{_PASSWORD}=[removed]"),
    "authorization-with-many-blanks": (
        f"Authorization:    Basic {_PW}",
        "Authorization:    [removed]",
    ),
    "authorization-in-a-list": (
        '{"Authorization": ["Basic ' + _PW + '"]}',
        '{"Authorization": [removed]',
    ),
    "authorization-in-a-go-map": (
        f"map[Authorization:[token {_PW}]]",
        "map[Authorization:[removed]",
    ),
    "authorization-on-two-lines": (
        f"Authorization:\n  Bearer {_PW}",
        "Authorization:[removed]",
    ),
    "cookie-header": (f"Set-Cookie: session={_PW}", "Set-Cookie: [removed]"),
    "long-flag": (f"login --{_PASSWORD} {_PW}", f"login --{_PASSWORD} [removed]"),
    "flag-in-an-argument-list": (
        f"['login', '--api-token', '{_PW}'] returned 1",
        "['login', '--api-token', '[removed]",
    ),
    "database-key-error": (f"Key (token)=({_PW}) exists", "Key (token)=[removed]"),
    "xml-element": (f"<{_PASSWORD}>{_PW}</{_PASSWORD}>", f"<{_PASSWORD}>[removed]"),
    "index-assignment": (f'env["TOKEN"] = "{_PW}"', 'env["TOKEN"] = [removed]'),
    "short-pass-name": (f"DB_PASS={_PW}", "DB_PASS=[removed]"),
    "query-with-an-at-sign": (
        f"GET https://h/x?email=a@b.c&key={_PW} failed",
        "GET [removed] failed",
    ),
    "address-list-with-a-query": (f"mongodb://u:p@h1:1,h2:2/db?sig={_PW}", "[removed]"),
    "url-that-swallows-a-name": (
        f'url=https://h/x,{_PASSWORD}="a@b {_PW}"',
        "url=[removed]",
    ),
    "url-with-one-slash": (f"at https:/u:{_PW}@h/x end", "at [removed] end"),
    "url-with-a-control-character-in-its-password": (
        f"x://u:a@b\r:{_PW}@h/x end",
        "[removed] end",
    ),
    "url-after-an-encoded-separator": (
        f"{_PASSWORD}%3Dx://u:p@h {_PW}",
        f"{_PASSWORD}%3D[removed]",
    ),
    "url-with-a-colour-code-before-a-dash": (
        f"x x://app:{_PW}\x1b[31m-{_SECRET}\x1b[0m@db/x end",
        "x [removed] end",
    ),
    "url-with-a-flag-in-its-password": (
        f"x://u:{_PW}-{_PASSWORD}\0@h/db end",
        "[removed] end",
    ),
    "url-with-a-flag-after-its-login": (
        f"x://u:{_PW}@h/a--{_PASSWORD}\0{_PW} end",
        "[removed]",
    ),
    "query-with-a-colour-code-before-a-dash": (
        f"GET https://h/x?sig=abc\x1b[0m-{_PW}-{_TOKEN} end",
        "GET https://h/x?[removed]",
    ),
    "path-with-a-name-before-a-colon": (f"/x?{_PW}&{_TOKEN}:a=b", "/x?[removed]"),
    "path-with-a-name-before-another-item": (f"/x?{_TOKEN}&a=1 {_PW}", "/x?[removed]"),
    "path-with-a-lowercase-encoded-sign": (f"/cb?sig%3d{_PW} end", "/cb?[removed] end"),
    "path-with-a-unicode-escaped-sign": (
        f"/cb?sig\\u003d{_PW} end",
        "/cb?[removed] end",
    ),
    "path-with-a-hex-escaped-sign": (f"/cb?sig\\x3D{_PW} end", "/cb?[removed] end"),
    "query-with-a-name-in-a-longer-word": (
        f"/x?max_{_TOKEN}s=5 rest",
        "/x?[removed]",
    ),
    "url-with-a-dash-in-its-scheme": (f"at x-y://u:{_PW}@h end", "at [removed] end"),
    "name-before-a-flag-that-a-nul-ends": (
        f"https://h/x?a=1&{_API_KEY}: {_PW} --{_TOKEN}\0y",
        "https://h/x?[removed]",
    ),
    "query-without-a-path": (f"GET ?sig={_PW} end", "GET ?[removed] end"),
    "path-with-an-encoded-sign": (f"/cb?sig%3D{_PW} end", "/cb?[removed] end"),
    "path-with-a-quoted-value": (f'/x?page="a {_PW}"', "/x?[removed]"),
    "url-query-without-a-sign": (
        f"GET https://h/reset?{_PW} failed",
        "GET https://h/reset?[removed] failed",
    ),
    "url-shortened-in-its-password": (
        f"value 'https://app:{_PW}...e.internal:7233/x', type=str",
        "value '[removed]', type=str",
    ),
    "url-with-a-word-after-a-port": (
        f"mongodb://h1:27017,h2:{_PW}...n/db end",
        "[removed] end",
    ),
    "second-url-in-compact-json-shortened": (
        '{"url":"https://api.x/v1","dsn":"postgres://app:' + _PW + '...h/db"}',
        '{"url":"[removed]',
    ),
    "second-url-after-a-comma-shortened": (
        f"https://a/b,postgres://app:{_PW}...h/db end",
        "[removed] end",
    ),
    "url-after-a-path-with-a-colon-shortened": (
        f'["-v","/a:/b","postgres://app:{_PW}...h/db"]',
        '["-v","/[removed]',
    ),
    "kept-two-urls-in-compact-json": (
        '{"a":"https://a/b","b":"https://h:443/x"}',
        '{"a":"https://a/b","b":"https://h:443/x"}',
    ),
    "kept-compact-json-with-a-url": (
        '{"url":"https://api.example.com","ok":false,"at":1766900000}',
        '{"url":"https://api.example.com","ok":false,"at":1766900000}',
    ),
    "kept-volume-mount": (
        "docker run -v /src:/app:ro failed",
        "docker run -v /src:/app:ro failed",
    ),
    "user-before-the-start-of-a-digest": ("x://bob@sha256: end", "[removed]: end"),
    "kept-ports": (
        "http://h:80/x, https://h:443: refused, x://h1:1,h2:2/db, 'ws://h:7233'.",
        "http://h:80/x, https://h:443: refused, x://h1:1,h2:2/db, 'ws://h:7233'.",
    ),
    "kept-url-with-a-five-digit-port": (
        "http://h:30443/x refused",
        "http://h:30443/x refused",
    ),
    "kept-url-before-a-sign": (
        'see https://h:. or <https://h:> or "https://h":"x"',
        'see https://h:. or <https://h:> or "https://h":"x"',
    ),
    "kept-ip-version-6": (
        "http://[::1]:80/x and http://[2001:db8::1]:8080",
        "http://[::1]:80/x and http://[2001:db8::1]:8080",
    ),
    "kept-url-before-a-reason": (
        "cannot reach https://h: refused",
        "cannot reach https://h: refused",
    ),
    "path-with-a-query": (
        f"Max retries exceeded with url: /c/b?sv=1&sig={_PW} (Caused by x)",
        "Max retries exceeded with url: /c/b?[removed] (Caused by x)",
    ),
    "kept-path-and-question": ("and/or? yes, a/b?c", "and/or? yes, a/b?c"),
    "url-that-starts-with-the-separator-of-a-name": (
        f"{_PASSWORD} ://u:p@h {_PW}",
        f"{_PASSWORD} :[removed]",
    ),
    "bearer-before-a-url": (
        f"Bearer x://bot:pw@git.example/x {_PW}",
        "Bearer [removed]",
    ),
    "two-urls-with-a-token-user": (
        f"x://token:{_PW}@h/a and x://token:{_PW}@h/b: refused",
        "[removed] and [removed]: refused",
    ),
    "name-after-a-token-user": (
        f"x://token:{_PW}@h/a {_PASSWORD}: {_PW}",
        f"[removed] {_PASSWORD}: [removed]",
    ),
    "url-with-a-token-user-that-ends-in-half-a-name": (
        f"POST https://x-access-{_TOKEN}:pw@git.example/api key={_PW} failed",
        "POST [removed]",
    ),
    "url-that-ends-in-half-a-name": (
        f"POST https://bot:pw@git.example/api key={_PW} failed",
        "POST [removed]",
    ),
    "query-that-ends-in-half-a-name": (
        f"GET https://h/x?a=1&api key: {_PW}",
        "GET https://h/x?[removed] key: [removed]",
    ),
    "url-before-a-name": (
        "https://u:p@h/x token expired",
        "[removed] token expired",
    ),
    "url-with-a-name-as-its-scheme": (
        f"{_SECRET}://https://u:p@h/ {_PW}",
        f"{_SECRET}:[removed]",
    ),
    "quote-and-comma-after-an-at-sign": (
        '{"dsn": "redis://app@srv:p\',' + _PW + '@h"}',
        '{"dsn": "[removed]',
    ),
    "bearer-glued-to-a-url": (f"postgres://u:p@h/d;Bearer {_PW}", "[removed]"),
    "header-pair": (
        f"[('Authorization', 'Bearer {_PW}')]",
        "[('Authorization', [removed]",
    ),
    "header-pair-of-bytes": (
        f"[(b'x-api-key', b'{_PW}')]",
        "[(b'x-api-key', [removed]",
    ),
    "header-pair-of-raw-bytes": (
        f"[(b'x-api-key', br'{_PW}')]",
        "[(b'x-api-key', [removed]",
    ),
    "name-and-value-fields": (
        f'{{"name":"DB_{_PASSWORD.upper()}","value":"{_PW}"}}',
        '{"name":"DB_PASSWORD",[removed]',
    ),
    "name-and-value-in-a-line": (
        f"name: DB_PASSWORD, value: {_PW}",
        "name: DB_PASSWORD, value: [removed]",
    ),
    "name-in-markup": (f"**{_PASSWORD}**: {_PW}", f"**{_PASSWORD}**: [removed]"),
    "name-before-a-thin-arrow": (f"{_PASSWORD} -> {_PW}", f"{_PASSWORD} -> [removed]"),
    "name-of-two-words": (f"API key: {_PW}", "API key: [removed]"),
    "plural-names": (f"secrets: {_PW}", "secrets: [removed]"),
    "plural-cookies": (f"cookies: {_PW}", "cookies: [removed]"),
    "name-before-a-reset-code": (
        f"{_PASSWORD}\x1b(B\x1b[m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "name-after-the-other-short-code": (
        f"\x1b)B{_PASSWORD}: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "name-before-a-one-byte-colour-code": (
        f"{_PASSWORD}\x9b0m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "name-before-a-written-out-colour-code": (
        f"{_PASSWORD}\\x1b[0m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "name-before-a-written-out-reset-code": (
        f"{_PASSWORD}\\u001b(B\\u001b[m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "name-before-octal-and-short-colour-codes": (
        f"{_PASSWORD}\\033[1;31m\\e[0m\\x1B[0m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "colon-after-a-colour-code-cut-short": (
        f"{_PASSWORD}\x1b[31:h{_PW}",
        f"{_PASSWORD}[removed]",
    ),
    "separator-after-a-colour-code-cut-short": (
        f"{_PASSWORD}\x1b[31=h{_PW}",
        f"{_PASSWORD}[removed]",
    ),
    "name-before-a-colour-code-with-colons": (
        f"{_PASSWORD}\x1b[38:2:255:0:0m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "name-split-by-a-colour-code-with-an-empty-field": (
        f"{_PASSWORD[:4]}\x1b[38:2::255:0:0m{_PASSWORD[4:]}: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "name-after-a-short-code": (f"\x1b(B{_PASSWORD}: {_PW}", f"{_PASSWORD}: [removed]"),
    "name-after-a-lone-escape": (
        f"\x1b {_PASSWORD}: {_PW}",
        f" {_PASSWORD}: [removed]",
    ),
    "name-between-underscores": (
        f"__{_PASSWORD}__: {_PW}",
        f"__{_PASSWORD}__: [removed]",
    ),
    "name-with-a-value-suffix": (
        f"{_PASSWORD}_value={_PW}",
        f"{_PASSWORD}_value=[removed]",
    ),
    "name-with-a-number": (f"{_PASSWORD}12={_PW}", f"{_PASSWORD}12=[removed]"),
    "name-with-a-number-after-an-underscore": (
        f"{_PASSWORD.upper()}_2024={_PW}",
        f"{_PASSWORD.upper()}_2024=[removed]",
    ),
    "digits-in-a-pair-before-a-separator": (
        '("password", "48151623420815"): refused',
        '("password", [removed]',
    ),
    "digits-after-bearer": (
        "Bearer 4815162342081548: invalid",
        "Bearer [removed]",
    ),
    "digits-after-a-name-before-a-separator": (
        "token 48151623: expired",
        "token[removed]",
    ),
    "digits-and-value-after-a-name": (
        f"{_PASSWORD} 2_value= {_PW}",
        f"{_PASSWORD}[removed]",
    ),
    "long-number-glued-to-a-name": (
        f"{_PASSWORD}-48151623: x",
        f"{_PASSWORD}[removed]",
    ),
    "name-with-an-index": (f"{_PASSWORD}[0]: {_PW}", f"{_PASSWORD}[0]: [removed]"),
    "flag-with-one-dash": (f"cmd -{_PASSWORD} {_PW}", f"cmd -{_PASSWORD} [removed]"),
    "kept-word-with-a-dash": (
        f"wrong-{_PASSWORD} error",
        f"wrong-{_PASSWORD} error",
    ),
    "closing-tag": (f"</{_PASSWORD} x='y'>{_PW}", f"</{_PASSWORD} [removed]"),
    "name-with-an-index-in-a-pair": (
        f'("{_PASSWORD}[0]", "{_PW}")',
        f'("{_PASSWORD}[0]", [removed]',
    ),
    "numbered-flag": (f"--{_PASSWORD}2 {_PW}", f"--{_PASSWORD}2 [removed]"),
    "flag-with-an-index": (
        f"--{_PASSWORD}[12] {_PW}",
        f"--{_PASSWORD}[12] [removed]",
    ),
    "numbered-flag-with-a-dash": (
        f"--{_PASSWORD}-1 {_PW}",
        f"--{_PASSWORD}-1 [removed]",
    ),
    "numbered-name-in-a-pair": (
        f'("DB_{_PASSWORD}_1", "{_PW}")',
        f'("DB_{_PASSWORD}_1", [removed]',
    ),
    "numbered-tag": (f"<{_PASSWORD}1 type='x'>{_PW}", f"<{_PASSWORD}1 [removed]"),
    "encoded-tag": (f"%3C{_PASSWORD}%3E{_PW}", f"%3C{_PASSWORD}%3E[removed]"),
    "hex-escaped-colon": (
        f"{_PASSWORD}\\x3a{_PW}",
        f"{_PASSWORD}\\x3a[removed]",
    ),
    "name-in-an-encoded-form": (
        f"user%5B{_PASSWORD}%5D={_PW}",
        f"user%5B{_PASSWORD}%5D=[removed]",
    ),
    "name-before-an-escaped-quote": (
        f"{_PASSWORD}\\u0022: {_PW}",
        f"{_PASSWORD}\\u0022: [removed]",
    ),
    "name-before-a-hex-escaped-quote": (
        f"{_PASSWORD}\\x22: {_PW}",
        f"{_PASSWORD}\\x22: [removed]",
    ),
    "name-before-an-escaped-form-feed": (
        f"{_PASSWORD}\\f: {_PW}",
        f"{_PASSWORD}\\f: [removed]",
    ),
    "name-of-two-words-with-a-tab": (f"api\tkey: {_PW}", "api\tkey: [removed]"),
    "name-with-an-escaped-underscore": (
        f"api\\_key: {_PW}",
        "api\\_key: [removed]",
    ),
    "name-before-an-escape-shown-with-a-caret": (
        f"{_PASSWORD}^[[0m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "name-before-an-escape-in-braces": (
        f"{_PASSWORD}\\u{{1b}}[0m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "colour-code-with-a-control-character-inside": (
        f"{_PASSWORD}\x1b[\r0m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "colour-code-with-a-control-character-before-its-sign": (
        f"{_PASSWORD}\x1b[\r?25h: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "colour-code-with-an-invisible-character-inside": (
        f"{_PASSWORD}\x1b\u200b[0m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "short-code-with-a-control-character-inside": (
        f"{_PASSWORD}\x1b(\rB: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "name-split-by-nested-codes-after-a-url": (
        f"postgres://u:p@hpass\\e\\e[0m[0mword: {_PW}",
        "[removed]",
    ),
    "colour-code-inside-the-start-of-another": (
        f"pass\\e\\e[0m[0mword: {_PW}",
        "password: [removed]",
    ),
    "colour-codes-too-deep-to-follow": (
        "pass" + "\\e[" * 9 + "0m" * 9 + f"word: {_PW}",
        "[removed]",
    ),
    "name-before-an-escaped-tab": (
        f"{_PASSWORD}\\t: {_PW}",
        f"{_PASSWORD}\\t: [removed]",
    ),
    "header-pair-of-raw-strings": (
        f"('{_PASSWORD}', r'{_PW}')",
        f"('{_PASSWORD}', [removed]",
    ),
    "name-before-a-one-byte-erase-code": (
        f"{_PASSWORD}\x9b0K: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "colour-codes-inside-each-other": (
        f"pass\\e[\\e[\\e[0m0m0mword: {_PW}",
        "password: [removed]",
    ),
    "long-flag-with-a-prefix": (
        f"--registry-{_PASSWORD} {_PW}",
        f"--registry-{_PASSWORD} [removed]",
    ),
    "tag-with-a-prefix": (
        f"<registry-{_PASSWORD} type='x'>{_PW}",
        f"<registry-{_PASSWORD} [removed]",
    ),
    "name-after-a-comma-in-a-url": (f"x://h,{_PASSWORD}=a@b {_PW}", "[removed]"),
    "name-with-a-dot": (f"api.key={_PW}", "api.key=[removed]"),
    "name-with-a-plus": (f"a=b&api+key={_PW}", "a=b&api+key=[removed]"),
    "plural-keys": (f"OPENAI_API_KEYS={_PW}", "OPENAI_API_KEYS=[removed]"),
    "name-with-a-slash": (f"api/key: {_PW}", "api/key: [removed]"),
    "name-with-brackets": (f"api[key]: {_PW}", "api[key]: [removed]"),
    "kept-name-with-three-signs": ("api---key: x", "api---key: x"),
    "name-with-two-blanks": (f"api  key: {_PW}", "api  key: [removed]"),
    "pass-after-a-dash": (f"--db-pass {_PW}", "--db-pass [removed]"),
    "flag-after-many-dashes": (
        f"{'-' * 60}{_PASSWORD} {_PW}",
        f"{'-' * 60}{_PASSWORD} [removed]",
    ),
    "header-pair-over-an-escaped-line-break": (
        f'"{_PASSWORD}",\\n "{_PW}"',
        f'"{_PASSWORD}",[removed]',
    ),
    "bearer-with-an-early-quote": (
        f"Bearer abcdef'{_PW}{_PW}",
        "Bearer [removed]",
    ),
    "kept-file-name-setting": (f"{_PASSWORD}_file=/run/x", f"{_PASSWORD}_file=/run/x"),
    "hex-escaped-equals-sign": (
        f"{_PASSWORD}\\x3d{_PW}",
        f"{_PASSWORD}\\x3d[removed]",
    ),
    "header-pair-with-escaped-quotes": (
        f'[\\"Authorization\\", \\"{_PW}\\"]',
        '[\\"Authorization\\", [removed]',
    ),
    "header-pair-with-a-tuple": (
        f"('{_PASSWORD}', ('{_PW}',))",
        f"('{_PASSWORD}', [removed]",
    ),
    "header-pair-with-a-blank-before-the-comma": (
        f"(u'{_PASSWORD}' , u'{_PW}')",
        f"(u'{_PASSWORD}' , [removed]",
    ),
    "git-error-with-a-token-user-keeps-its-reason": (
        f"unable to access 'https://x-access-token:{_PW}@h/o/r/': error: 403",
        "unable to access '[removed]': error: 403",
    ),
    "name-after-a-plain-user": (
        f"x://u:p@h/{_PASSWORD}=a {_PW}",
        "[removed]",
    ),
    "header-pair-with-a-list": (
        f'["Authorization", ["Basic {_PW}"]]',
        '["Authorization", [removed]',
    ),
    "short-bearer-value-in-single-quotes": (
        f"['Bearer {_PW}']",
        "['Bearer [removed]",
    ),
    "basic-after-a-url": (f"x://u:p@h/d;Basic {_PW}", "[removed]"),
    "name-before-the-at-sign-of-a-url": (f"x://h/a,token=u@b {_PW}", "[removed]"),
    "short-basic-value-in-a-list": (f'["Basic {_PW}"]', '["Basic [removed]'),
    "subscription-key-header": (
        f"Ocp-Apim-Subscription-Key: {_PW}",
        "Ocp-Apim-Subscription-Key: [removed]",
    ),
    "two-queries-keep-the-text-between": (
        "see https://h/x?a=1, then https://h/y?b=2 (both)",
        "see https://h/x?[removed], then https://h/y?[removed] (both)",
    ),
    "basic-of-the-least-length": ("Basic " + "a" * 16, "Basic [removed]"),
    "bearer-of-the-least-length": ("Bearer " + "a" * 16, "Bearer [removed]"),
    "bearer-with-a-colon": ("Bearer keyid:" + "s" * 24, "Bearer [removed]"),
    "bearer-with-many-blanks": (
        "Bearer" + " " * 60 + "a" * 16,
        "Bearer" + " " * 60 + "[removed]",
    ),
    "bearer-before-a-colon": (f"Bearer: {_PW}", "Bearer: [removed]"),
    "bearer-before-an-equals-sign": (f"bearer={_PW}", "bearer=[removed]"),
    "value-on-the-next-line": (
        f"- name: DB_{_PASSWORD.upper()}\n  value: {_PW}",
        f"- name: DB_{_PASSWORD.upper()}\n  value: [removed]",
    ),
    "value-attribute-after-the-name": (
        f'<add key="{_PASSWORD}" value="{_PW}"/>',
        f'<add key="{_PASSWORD}" value=[removed]',
    ),
    "value-after-many-blanks": (
        f"name: {_PASSWORD}\n{' ' * 60}value : {_PW}",
        f"name: {_PASSWORD}\n{' ' * 60}value : [removed]",
    ),
    "value-after-an-escaped-line-break": (
        f"name: {_PASSWORD}\\r\\n  value: {_PW}",
        f"name: {_PASSWORD}\\r\\n  value: [removed]",
    ),
    "tag-with-a-value": (
        f'<config><{_PASSWORD} value="{_PW}"/></config>',
        f"<config><{_PASSWORD} [removed]",
    ),
    "tag-that-is-a-bearer-header": (
        f"invalid header <Bearer {_PW}> received",
        "invalid header <Bearer [removed]",
    ),
    "unicode-escaped-colon": (
        f"{_PASSWORD}\\u003a{_PW}",
        f"{_PASSWORD}\\u003a[removed]",
    ),
    "quoted-pair-with-many-blanks": (
        f'("{_PASSWORD}",{" " * 40}\n"{_PW}")',
        f'("{_PASSWORD}",{" " * 40}[removed]',
    ),
    "short-quoted-bearer-with-many-blanks": (
        f'"Bearer{" " * 60}{_PW}"',
        f'"Bearer{" " * 60}[removed]',
    ),
    "unicode-escaped-equals-sign": (
        f"{_PASSWORD}\\u003d{_PW}",
        f"{_PASSWORD}\\u003d[removed]",
    ),
    "unicode-escaped-tag": (
        f"\\u003c{_PASSWORD}\\u003e{_PW}",
        f"\\u003c{_PASSWORD}\\u003e[removed]",
    ),
    "bearer-with-a-quoted-value": (
        'Bearer "' + "Zq9" * 8 + '"',
        "Bearer [removed]",
    ),
    "bearer-with-a-value-in-single-quotes": (
        "Bearer '" + "Zq9" * 8 + "'",
        "Bearer [removed]",
    ),
    "flag-with-a-dot": (f"--db.{_PASSWORD} {_PW}", f"--db.{_PASSWORD} [removed]"),
    "bearer-split-after-a-short-code-cut-short": (
        f"\x1b(be\x1b[0marer: {_PW}",
        "(bearer: [removed]",
    ),
    "short-quoted-bearer-before-a-nul": (
        f'x "Bearer\0{_PW}"',
        'x "Bearer [removed]',
    ),
    "kept-bearer-before-a-colour-code": ("Bearer\x1b[0m failed", "Bearer failed"),
    "bearer-in-a-pair-before-a-nul": (
        f"(Bearer\0', '{_PW}')",
        "(Bearer', [removed]",
    ),
    "basic-before-a-nul": ("Basic\0" + "Zq9" * 8, "Basic [removed]"),
    "short-quoted-basic-before-a-nul": (
        f'x "Basic\0{_PW}"',
        'x "Basic [removed]',
    ),
    "bearer-before-a-nul": ("Bearer\0" + "Zq9" * 8, "Bearer [removed]"),
    "bearer-before-a-colour-code": ("Bearer\x1b[1m" + "Zq9" * 8, "Bearer [removed]"),
    "flag-in-a-nul-separated-list": (
        f"mysql\0-u\0root\0--{_PASSWORD}\0{_PW}\0db",
        f"mysql-uroot--{_PASSWORD} [removed]",
    ),
    "name-and-value-after-an-angle-bracket": (
        f"<{_PASSWORD}_value:{_PW}-token x>",
        f"<{_PASSWORD}_value:[removed]",
    ),
    "name-after-an-angle-bracket": (
        f"<{_PASSWORD}:dev-{_SECRET} host:db>",
        f"<{_PASSWORD}:[removed]",
    ),
    "digits-after-a-name-after-an-angle-bracket": (
        f"<{_TOKEN}-1234567:my-{_SECRET} x>",
        f"<{_TOKEN}[removed]",
    ),
    "tag-with-a-namespace": (
        f"<ns:db-{_PASSWORD} type='x'>{_PW}",
        f"<ns:db-{_PASSWORD} [removed]",
    ),
    "bearer-before-a-nul-and-the-shortest-value": (
        "Bearer\0" + "a" * 16,
        "Bearer [removed]",
    ),
    "flag-after-a-nul-with-many-blanks": (
        f"cmd\0-{_PASSWORD}" + " " * 10 + _PW,
        f"cmd-{_PASSWORD} [removed]",
    ),
    "flag-in-capitals-after-a-control-character": (
        f"cmd\x1f-{_PASSWORD.upper()} {_PW}",
        f"cmd-{_PASSWORD.upper()} [removed]",
    ),
    "flag-with-a-dot-before-a-nul": (
        f"--db.{_PASSWORD}\0{_PW}",
        f"--db.{_PASSWORD} [removed]",
    ),
    "flag-with-a-dot-and-a-number": (
        f"--{_PASSWORD}.1 {_PW}",
        f"--{_PASSWORD}.1 [removed]",
    ),
    "tag-with-dots": (
        f"<app.db.{_PASSWORD} type='x'>{_PW}",
        f"<app.db.{_PASSWORD} [removed]",
    ),
    "tag-with-escaped-brackets": (
        f"\\x3c{_PASSWORD}\\x3e{_PW}",
        f"\\x3c{_PASSWORD}\\x3e[removed]",
    ),
    "digits-and-escapes-after-a-name": (
        f"{_PASSWORD}\\t 1234\\t: x",
        f"{_PASSWORD}[removed]",
    ),
    "digits-before-an-encoded-separator": (
        f"{_PASSWORD} 1234%3D{_PW}",
        f"{_PASSWORD}[removed]",
    ),
    "name-before-a-backslash-and-value": (
        f"HKLM\\{_PASSWORD}\\value: {_PW}",
        f"HKLM\\{_PASSWORD}\\value: [removed]",
    ),
    "pair-over-escaped-lines": (
        f'"{_PASSWORD}",\\r\\n\\t "{_PW}"',
        f'"{_PASSWORD}",[removed]',
    ),
    "pair-with-a-template-string": (
        f'("{_PASSWORD}", t"{_PW}")',
        f'("{_PASSWORD}", [removed]',
    ),
    "name-before-a-written-out-backspace": (
        f"{_PASSWORD}\\b: {_PW}",
        f"{_PASSWORD}\\b: [removed]",
    ),
    "pair-with-a-string-of-sql": (
        f"('{_PASSWORD}', E'{_PW}')",
        f"('{_PASSWORD}', [removed]",
    ),
    "query-in-backticks": (
        "see `https://h/x?a=1` ok",
        "see `https://h/x?[removed]` ok",
    ),
    "pair-with-an-f-string": (
        f'("{_PASSWORD}", f"{_PW}")',
        f'("{_PASSWORD}", [removed]',
    ),
    "pair-with-a-set": (
        f"('{_PASSWORD}', {{'{_PW}'}})",
        f"('{_PASSWORD}', [removed]",
    ),
    "name-before-a-colour-code-with-a-nul": (
        f"{_PASSWORD}\x1b[3\x001m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "name-before-a-colour-code-with-other-controls": (
        f"{_PASSWORD}\x1b[\x01\x1d\x7f0m: {_PW}",
        f"{_PASSWORD}: [removed]",
    ),
    "url-with-capital-escaped-slashes": (
        f"https:\\u002F\\u002Fuser:{_PW}@host/x",
        "[removed]",
    ),
    "url-cut-in-a-password-of-digits": ("redis://:123456...h/0", "[removed]"),
    "quoted-flag": (f'cmd "--{_PASSWORD}" {_PW}', f'cmd "--{_PASSWORD}" [removed]'),
    "flag-after-a-written-out-line-break": (
        f"Usage: app\\n-{_PASSWORD} {_PW}",
        f"Usage: app\\n-{_PASSWORD} [removed]",
    ),
    "flag-after-a-written-out-tab": (
        f"a\\t-{_PASSWORD} {_PW}",
        f"a\\t-{_PASSWORD} [removed]",
    ),
    "token-after-a-question": (f"what? {_GH}", "what? [removed]"),
    "path-with-a-flag-before-a-nul-and-a-sign": (
        f"GET /x?{_PW}--{_PASSWORD}\0a=b end",
        "GET /x?[removed]",
    ),
    "colon-and-a-digit-after-a-colour-code-cut-short": (
        f"{_PASSWORD}\x1b[:3h{_PW}",
        f"{_PASSWORD}[:[removed]",
    ),
    "flag-with-a-dot-after-a-nul": (
        f"cmd\0-db.{_PASSWORD} {_PW} end",
        f"cmd-db.{_PASSWORD} [removed]",
    ),
    "flag-with-a-quote-after-a-nul": (
        f'cmd\0-{_PASSWORD}" {_PW} end',
        f'cmd-{_PASSWORD}" [removed]',
    ),
    "flag-at-the-start-before-a-nul": (f"-{_PASSWORD}\0x", f"-{_PASSWORD} [removed]"),
    "quoted-bearer-before-a-nul": ("'Bearer'\0" + _PW, "'Bearer' [removed]"),
    "quoted-basic-at-the-start-before-a-nul": ("'Basic\0x'", "'Basic [removed]"),
    "flag-before-a-colour-code": (
        f"--{_PASSWORD}\x1b[1m{_PW}",
        f"--{_PASSWORD} [removed]",
    ),
    "flag-before-a-value-that-ends-in-a-name": (
        f"cmd\0--{_PASSWORD}\0{_PW}-{_TOKEN} end",
        f"cmd--{_PASSWORD} [removed]",
    ),
    "flag-with-a-prefix-in-a-nul-separated-list": (
        f"cmd\0--registry_subscription_key\0{_PW}\0x",
        "cmd--registry_subscription_key [removed]",
    ),
    "flag-after-a-word-in-a-nul-separated-list": (
        f"docker\0run\0image\0-{_PASSWORD}\0{_PW}",
        f"dockerrunimage-{_PASSWORD} [removed]",
    ),
    "two-flags-and-the-first-in-a-url": (
        f"x://u:{_PW}-{_PASSWORD}\0@h/db --{_PASSWORD}\0{_PW}",
        f"[removed] --{_PASSWORD} [removed]",
    ),
    "kept-flag-before-a-line-break": (
        f"use --{_PASSWORD}\x1b[0m\n",
        f"use --{_PASSWORD}\n",
    ),
    "flag-before-a-name-with-a-separator": (
        f"--{_PASSWORD}\0{_PW} {_TOKEN}: x",
        f"--{_PASSWORD} [removed]",
    ),
    "kept-flag-at-the-end": (f"use --{_PASSWORD}\x1b[0m", f"use --{_PASSWORD}"),
    "percent-encoded-colon": (f"{_PASSWORD}%3A{_PW}", f"{_PASSWORD}%3A[removed]"),
    "xml-element-with-a-long-attribute": (
        f"<{_PASSWORD} {'a' * 200}>{_PW}<",
        f"<{_PASSWORD} [removed]",
    ),
    "signature-header": (f"X-Hub-Signature: {_PW}", "X-Hub-Signature: [removed]"),
    "deeper-escaped-double-quote": (
        '{\\"password\\": \\"a\\\\\\"' + _PW + '\\"}',
        '{\\"password\\": [removed]',
    ),
    "aligned-equals": (
        f'password             = "{_PW}"',
        "password             = [removed]",
    ),
    "aligned-colon": (f"api_key:        {_PW}", "api_key:        [removed]"),
    "escaped-slash-in-basic": (
        '{"Authorization":"Basic ' + "a" * 9 + "\\/" + "b" * 20 + '"}',
        '{"Authorization":[removed]',
    ),
    "escaped-slash-in-a-bare-basic": (
        "Basic " + "a" * 9 + "\\/" + "b" * 20,
        "Basic [removed]",
    ),
    "escaped-slash-in-base64-json": (
        "auth " + "ey" + "J" + "a" * 20 + "\\/" + "b" * 9 + " end",
        "auth [removed] end",
    ),
    "coloured-quoted-value": (
        f"password=\x1b[32m'a {_PW}'\x1b[0m end",
        "password=[removed]",
    ),
    "digest-after-userinfo": (
        f"oci://u:{_PW}@ghcr.io/org/img{_DIGEST}",
        "[removed]",
    ),
    "registry-path-with-at-sign": (
        "https://registry.example/@types/node",
        "[removed]",
    ),
    "digest-as-host": (f"https://u:{_PW}@sha256:1/x", "[removed]"),
    "escaped-slashes": (f"https:\\/\\/user:{_PW}@host\\/x", "[removed]"),
    "slashes-in-unicode-escapes": (
        f"https:\\u002f\\u002Fuser:{_PW}@host",
        "[removed]",
    ),
    "slashes-escaped-more-than-once": (
        "https:" + ("\\" * 8 + "/") * 2 + f"user:{_PW}@host",
        "[removed]",
    ),
    "assignment-inside-userinfo": (
        "postgres://u:" + _PW + "&pwd=z@host/db",
        "[removed]",
    ),
    "quoted-value-in-query": (
        f'https://h/x?{_PASSWORD}="a {_PW}"',
        "https://h/x?[removed]",
    ),
    "quoted-value-in-query-after-space": (
        f'https://h/x?a=" {_PW}"',
        "https://h/x?[removed]",
    ),
    "single-quoted-value-in-path-query-after-space": (
        f"/path?a=' {_PW}'",
        "/path?[removed]",
    ),
    "single-quoted-url-with-quoted-value-after-space": (
        f"see 'https://h/x?a=' {_PW}'",
        "see 'https://h/x?[removed]",
    ),
    "bare-quoted-query-after-space": (
        f'https://h/x?" {_PW}"',
        "https://h/x?[removed]",
    ),
    "escaped-quote-in-double-quoted-url-query-after-space": (
        f'"https://h/x?a=1\\" {_PW}\\"',
        '"https://h/x?[removed]',
    ),
    "double-backslash-before-closing-quote-preserves-trailing-text": (
        '"https://h/x?a=1\\\\" ok',
        '"https://h/x?[removed]\\\\" ok',
    ),
    "closed-double-quoted-url-query-preserves-trailing-text": (
        'see "https://h/x?a=1" ok',
        'see "https://h/x?[removed]" ok',
    ),
    "closed-single-quoted-url-query-preserves-trailing-text": (
        "see 'https://h/x?a=1' ok",
        "see 'https://h/x?[removed]' ok",
    ),
    "paired-quotes-before-url-query-still-truncates-opening-quote": (
        f'""https://h/x?a=1" {_PW}"',
        '""https://h/x?[removed]',
    ),
    "json-paired-quotes-before-url-query-still-truncates-opening-quote": (
        f'{{"k":"v","u":https://h/x?a=1" {_PW}"}}',
        '{"k":"v","u":https://h/x?[removed]',
    ),
    "escaped-quote-in-prefix-before-url-query-still-truncates-opening-quote": (
        f'\\"https://h/x?a=1" {_PW}"',
        '\\"https://h/x?[removed]',
    ),
    "aws-session-key": (f"id {_aws('AS' + 'IA')}", "id [removed]"),
    "google-key": (f"key {_google()}", "key [removed]"),
    "jwt-start-with-an-early-escaped-slash": (
        "a ey" + "J" + "a" * 10 + "\\/" + "a" * 30 + " end",
        "a [removed] end",
    ),
    "key-that-holds-the-start-of-a-jwt": (
        "id s" + "k-" + "a1" * 5 + "ey" + "J" + "b2" * 15 + " end",
        "id [removed] end",
    ),
    "name-in-a-key-that-holds-the-start-of-a-jwt": (
        "id s" + "k-" + "a1" * 5 + "ey" + "J" + "b2" * 10 + f"{_TOKEN}=x",
        "id [removed]",
    ),
    "headscale-key-with-an-early-underscore": (
        "id hs" + "key-auth-a1_" + "a1" * 20 + " end",
        "id [removed] end",
    ),
    "key-glued-to-a-login-and-a-name": (
        "id s" + "k-" + "a1" * 5 + "_" + "b2" * 5 + f"\0x://u@h/{_TOKEN}=x y",
        "id [removed]",
    ),
    "post-quantum-age-key": (
        "id AGE-SEC" + "RET-KEY-PQ-1" + "Q9" * 20 + " end",
        "id [removed] end",
    ),
    "auth-escaped-twice": (
        '\\\\\\"auth\\\\\\": \\\\\\"' + _PW,
        '\\\\\\"auth\\\\\\": [removed]',
    ),
    "second-token-that-holds-another-format": (
        f"id {_sk()} then {_sk()}-{_aws()}.{_PW} end",
        "id [removed] then [removed] end",
    ),
    "text-between-two-tokens": (
        f"a {_GH} middle {_aws()} b",
        "a [removed] middle [removed] b",
    ),
    "kept-flag-after-a-nul-without-a-value": (
        f"x\0--{_PASSWORD} ",
        f"x--{_PASSWORD} ",
    ),
    "key-that-holds-an-aws-id": (
        "id s" + "k-" + "a1" * 5 + _aws() + "b2" * 5 + " end",
        "id [removed] end",
    ),
    "jwt-start-with-underscores": ("id ey" + "J" + "abc_" * 6, "id [removed]"),
    "jwt-start-with-signs": ("id ey" + "J" + "ab+/" * 6, "id [removed]"),
    "google-access-token-with-capitals": (
        "id ya" + "29." + "A0b_" * 6,
        "id [removed]",
    ),
    "fine-grained-token-with-an-underscore": (
        "x_github" + "_pat_" + "11ABCDEFG0_" * 2,
        "x_[removed]",
    ),
    "slack-cookie-with-an-encoded-sign": (
        "id xox" + "d-" + "A0" * 8 + "%3D" + _PW + " end",
        "id [removed] end",
    ),
    "slack-cookie": (
        "id xox" + "d-" + "A0" * 8 + "%2B" + _PW + "%2f" + _PW + " end",
        "id [removed] end",
    ),
    "slack-app-token": ("id xapp" + "-1-" + "A0" * 8, "id [removed]"),
    "google-access-token": ("id ya" + "29." + "a0-_" * 6, "id [removed]"),
    "google-service-account-token": (
        "id ya" + "29." + "c.c0" + "a0-_" * 6 + "." + _PW,
        "id [removed]",
    ),
    "google-client-secret": ("id GOC" + "SPX-" + "a0-_" * 6, "id [removed]"),
    "vikunja-token": ("id t" + "k_" + "0a" * 20 + " end", "id [removed] end"),
    "kept-vikunja-token-one-shorter": (
        "id t" + "k_" + "0a" * 19 + "0",
        "id t" + "k_" + "0a" * 19 + "0",
    ),
    "headscale-key-after-a-code-that-was-cut": (
        "key \x1b[31" + "hs" + "key-auth-" + "a0" * 16 + " end",
        "key [31[removed] end",
    ),
    "jwt": (f"auth {_jwt()}", "auth [removed]"),
    "jwt-start-of-the-least-length": ("a ey" + "J" + "a" * 17, "a [removed]"),
    "kept-jwt-start-one-shorter": ("a ey" + "J" + "a" * 16, "a ey" + "J" + "a" * 16),
    "parse-error-after-a-name": (
        "Unexpected token: '}'",
        "Unexpected token: [removed]",
    ),
    "prose-after-a-name": (
        "Error creating secret: namespaces x not found",
        "Error creating secret: [removed]",
    ),
    "log-line-after-a-name": (
        "Invalid token\n2026-12-27 18:00:01 no space left",
        "Invalid token[removed]",
    ),
    "prose-after-authorization": (
        "Authorization: permission denied",
        "Authorization: [removed]",
    ),
    "next-line-of-an-empty-value": (
        f"{_PASSWORD.upper()}=\nUSER=bob",
        "PASSWORD=[removed]",
    ),
    "sk-after-a-word-that-ends-in-ta": (f"env\0beta\0{_sk()}", "envbeta[removed]"),
    "word-with-sk-in-it": ("id disk-encryption-set-name-1", "id di[removed]"),
    "url-with-a-name-in-its-scheme": ("basic://a/b@h end", "[removed] end"),
    "url-of-an-image": ("docker://alpine:latest end", "[removed] end"),
    "url-with-a-plus-and-a-revision": (
        "git+https://github.com/o/r@main end",
        "[removed] end",
    ),
    "path-with-a-harmless-query": ("GET /x?page=2 end", "GET /x?[removed] end"),
    "queries-before-closing-signs": (
        '(/x?a=1); [/x?a=1]; {/x?a=1}; "/x?a=1": end',
        '(/x?[removed]); [/x?[removed]]; {/x?[removed]}; "/x?[removed]": end',
    ),
    "queries-before-an-angle-bracket-and-a-backslash": (
        "</x?a=1> /x?a=1\\ end",
        "</x?[removed]> /x?[removed]\\ end",
    ),
    "name-with-a-five-digit-number": (
        f"{_PASSWORD}12345: {_PW}",
        f"{_PASSWORD}[removed]",
    ),
    "sk-in-task-behind-a-digit": (f"9ta{_sk()} end", "9ta[removed] end"),
    "sk-in-task-behind-an-underscore": (f"_ta{_sk()} end", "_ta[removed] end"),
    "image-digest": (
        f"failed to pull oci://ghcr.io/org/img{_DIGEST}: not found",
        f"failed to pull oci://ghcr.io/org/img{_DIGEST}: not found",
    ),
    "kept-limit-message": (
        "max_tokens=4096 exceeds the limit",
        "max_tokens=4096 exceeds the limit",
    ),
    "kept-pass-without-an-underscore": ("3 pass: 2 fail", "3 pass: 2 fail"),
    "kept-password-prose": (
        'password authentication failed for user "app"',
        'password authentication failed for user "app"',
    ),
    "kept-bearer-prose": (
        "Bearer authentication is required",
        "Bearer authentication is required",
    ),
    "kept-basic-one-character-short": ("Basic " + "a" * 15, "Basic " + "a" * 15),
    "bearer-one-character-short": ("Bearer " + "a" * 15, "Bearer " + "a" * 15),
    "kept-name-without-a-value": (f"Enter {_PASSWORD}: ", f"Enter {_PASSWORD}: "),
    "kept-token-in-the-other-case": (f"id {_aws().lower()}", f"id {_aws().lower()}"),
    "query-of-a-url-with-one-slash": (
        "see https:/h/x?abc ok",
        "see https:/h/x?[removed] ok",
    ),
    "second-login-url-of-a-word-with-a-token-user": (
        f"x://a:b@h,y://{_TOKEN}:p@h {_PW}",
        "[removed]",
    ),
    "login-url-with-a-token-user-after-a-plain-url": (
        f"x://a/b,y://{_TOKEN}:p@h {_PW}",
        "[removed]",
    ),
    "kept-quoted-auth-with-a-bracket": ('x["auth"]: y', 'x["auth"]: y'),
    "kept-name-with-a-colon-inside": ("api:key=x", "api:key=x"),
    "kept-name-with-an-equals-sign-inside": ("api=key=x", "api=key=x"),
    "kept-name-with-an-angle-bracket-inside": ("api>key=x", "api>key=x"),
    "kept-log-line-with-a-t-in-its-time": (
        "Invalid token\n2026-12-27T18:00:01: no space left",
        "Invalid token\n2026-12-27T18:00:01: no space left",
    ),
    "kept-task-id": ("task-" + "a1" * 12, "task-" + "a1" * 12),
    "kept-ssh-remote": (
        "git@github.com:o/r.git: Permission denied",
        "git@github.com:o/r.git: Permission denied",
    ),
    "kept-quoted-secret-name": (
        'secret "platform-db" not found',
        'secret "platform-db" not found',
    ),
    "kept-question-mark": ("what? why? https://x", "what? why? https://x"),
    "kept-non-latin-text": ("Fehler: größe 日本語 😀", "Fehler: größe 日本語 😀"),
    "colour-codes": ("\x1b[31mred\x1b[0m text", "red text"),
    "mixed-control-characters": ("a\tb\nc\x07d\u202ee", "a\tb\ncde"),
}


@pytest.mark.parametrize("name", sorted(_SCRUB_CASES))
def test_scrub_message_results(name: str) -> None:
    text, expected = _SCRUB_CASES[name]
    result = scrub_message(text)
    assert result == expected
    assert scrub_message(result) == result
    _assert_clean(result)


_NAMES = [
    _PASSWORD,
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    _TOKEN,
    "credential",
    "credentials",
    "signature",
    _API_KEY,
    "api-key",
    "apikey",
    "access_key",
    "private_key",
    "secret_key",
    "account_key",
    "auth_key",
    "authkey",
    "master_key",
    "encryption_key",
    "signing_key",
    _PASSWORD + "s",
    "db_pass",
    "subscription_key",
    "input_value",
    "authorization",
    "cookie",
    "bearer",
    "secrets",
    "cookies",
    "db-pass",
    "api_keys",
]


@pytest.mark.parametrize("name", _NAMES)
def test_every_listed_name_takes_its_value_with_it(name: str) -> None:
    assert scrub_message(f"{name}=abc") == f"{name}=[removed]"
    assert scrub_message(f"{name.upper()}=abc") == f"{name.upper()}=[removed]"


@pytest.mark.parametrize(
    "text",
    ["--{} {}", "-{} {}", "<{} x='y'>{}", "cmd\0--{}\0{}", "cmd\0-{} {}"],
    ids=ascii,
)
def test_a_flag_or_tag_may_have_40_characters_before_the_name(text: str) -> None:
    name = "a" * 39 + "_" + _PASSWORD
    assert _PW not in scrub_message(text.format(name, _PW))


@pytest.mark.parametrize("sign", ["/", "?", "#", ",", ";", "&", "="])
def test_a_name_in_a_url_takes_the_text_after_it(sign: str) -> None:
    assert scrub_message(f"x://h{sign}{_TOKEN}:a@b {_PW}") == "[removed]"


def test_a_name_that_is_the_plain_user_of_a_url_does_not_count() -> None:
    assert scrub_message(f"x://{_TOKEN}:a@b end") == "[removed] end"


@pytest.mark.parametrize("last", ["m", "K", "J", "H", "h", "l"])
def test_a_colour_code_between_a_name_and_its_separator_is_dropped(last: str) -> None:
    for code in (f"\x1b[?1;2{last}", f"\x9b2{last}", f"\\x1b[2{last}"):
        assert scrub_message(f"{_PASSWORD}{code}: x") == f"{_PASSWORD}: [removed]"


@pytest.mark.parametrize("name", _NAMES)
def test_a_long_code_that_was_cut_does_not_take_the_start_of_a_name(name: str) -> None:
    assert scrub_message(f"\x1b[31{name}: {_PW}") == f"[31{name}: [removed]"


@pytest.mark.parametrize(
    "code", ["\x1b(0", "\x1b(A", "\x1b)0", "\x1b\r(B", "\\033(B", "\\e(B"]
)
def test_a_short_code_inside_a_name_is_dropped(code: str) -> None:
    assert scrub_message(f"pass{code}word: {_PW}") == f"{_PASSWORD}: [removed]"


@pytest.mark.parametrize(
    "name", [*map(str.upper, _NAMES), "Account Key", "Authorization", "Bearer"]
)
def test_a_short_code_that_was_cut_does_not_take_the_start_of_a_name(name: str) -> None:
    assert scrub_message(f"\x1b({name}: {_PW}") == f"({name}: [removed]"


@pytest.mark.parametrize(
    "secret",
    [
        _aws(),
        _aws("AS" + "IA"),
        _google(),
        "AGE-" + "SECRET-KEY-1" + "QPZRY9X8" * 7,
        "Basic " + "Zq9" * 8,
    ],
)
def test_a_short_code_that_was_cut_does_not_take_the_start_of_a_secret(
    secret: str,
) -> None:
    result = scrub_message(f"\x1b({secret}")
    assert result in {"([removed]", "(Basic [removed]"}


_HIDDEN_CHARACTERS = [
    "\x00",
    "\x01",
    "\x08",
    "\x0b",
    "\x0c",
    "\r",
    "\x1a",
    "\x1b",
    "\x1c",
    "\x1f",
    "\x7f",
    "\x80",
    "\x9a",
    "\x9b",
    "\x9c",
    "\x9f",
    "\xad",
    "\u200b",
    "\u200d",
    "\u200f",
    "\u202a",
    "\u202e",
    "\u2060",
    "\u2062",
    "\u2066",
    "\u2069",
    "\u061c",
    "\u180e",
    "\u206f",
    "\U000e0000",
    "\U000e0041",
    "\U000e007f",
    "\ufeff",
    "\ud800",
    "\udfff",
]


@pytest.mark.parametrize("character", _HIDDEN_CHARACTERS, ids=ascii)
def test_hidden_characters_are_dropped(character: str) -> None:
    assert scrub_message(f"a{character}b") == "ab"


@pytest.mark.parametrize("character", ["\t", "\n", "\xa0", "\u2028", "é", "😀"])
def test_other_characters_are_kept(character: str) -> None:
    assert scrub_message(f"a{character}b") == f"a{character}b"


# scrub_message: the cut


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", ""),
        ("a" * 499, "a" * 499),
        ("a" * 500, "a" * 500),
        ("a" * 501, "a" * 500),
        ("a" * 5000, "a" * 500),
        ("é" * 600, "é" * 500),
        ("😀" * 600, "😀" * 500),
    ],
)
def test_the_result_is_cut_to_500_characters(text: str, expected: str) -> None:
    assert scrub_message(text) == expected


@pytest.mark.parametrize("start", [400, 495, 496, 497, 499, 500, 501])
def test_a_token_near_the_cut_leaves_no_part_of_itself(start: int) -> None:
    result = scrub_message("x" * start + _GH)
    assert result == ("x" * start + "[removed]")[:500]
    assert "ghp" not in result
    assert "aB3" not in result


def test_a_key_header_after_the_cut_still_leaves_the_text_before_the_cut() -> None:
    assert scrub_message("x" * 600 + _pem() + _BODY) == "x" * 500


def test_a_digest_that_the_cut_splits_is_removed_with_its_url() -> None:
    url = "oci://ghcr.io/org/img" + _DIGEST
    prefix = "x" * (500 - 5 - url.index("@") - 1) + " "
    cut = (prefix + url)[:500]
    assert cut.endswith("@sha2")
    assert scrub_message(prefix + url) == prefix + "[removed]"


# scrub_message: tokens, digits and escapes


def test_a_pattern_that_definitions_adds_is_removed_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    extra = re.compile(r"\bzq9-[0-9]{10}\b")
    monkeypatch.setattr(
        run_events, "_SECRET_VALUE_PATTERNS", (*_SECRET_VALUE_PATTERNS, extra)
    )
    assert scrub_message("a zq9-1234567890 b") == "a [removed] b"


_VALUE_PATTERN_SAMPLES = [
    *(_github(letter) for letter in "pousr"),
    *(_slack(letter) for letter in "abprs"),
    _fine_grained(),
    _sk(),
    _aws(),
    _pem(),
    _pem(""),
]


def test_every_secret_value_pattern_has_a_sample() -> None:
    unsampled = [
        pattern.pattern
        for pattern in _SECRET_VALUE_PATTERNS
        if not any(pattern.search(sample) for sample in _VALUE_PATTERN_SAMPLES)
    ]
    assert unsampled == []


@pytest.mark.parametrize("index", range(len(_VALUE_PATTERN_SAMPLES)))
def test_a_sample_of_every_secret_value_pattern_is_removed(index: int) -> None:
    sample = _VALUE_PATTERN_SAMPLES[index]
    expected = (
        "before [removed]" if sample.startswith("-----") else "before [removed] after"
    )
    assert scrub_message(f"before {sample} after") == expected


@pytest.mark.parametrize(
    "token",
    [
        *(_github(letter) for letter in "pousr"),
        *(_slack(letter) for letter in "abeprs"),
        "s" + "k-" + "a1_-" * 6,
        _aws(),
        _google(),
        _jwt(),
    ],
)
def test_a_token_goes_whole_after_an_underscore(token: str) -> None:
    assert scrub_message(f"x_{token} end") == "x_[removed] end"


_LETTERS = string.ascii_letters + string.digits


@pytest.mark.parametrize(
    ("prefix", "letters", "length"),
    [
        ("s" + "k-proj-", _LETTERS + "-_", 48),
        ("gh" + "p_", _LETTERS, 36),
        ("github" + "_pat_", _LETTERS + "_", 82),
        ("xox" + "b-", _LETTERS + "-", 50),
        ("xox" + "d-", _LETTERS + "+/", 120),
        ("AI" + "za", _LETTERS + "-_", 35),
        ("GOC" + "SPX-", _LETTERS + "-_", 28),
        ("ya" + "29.", _LETTERS + "-_.", 60),
        ("ts" + "key-auth-", _LETTERS, 40),
        ("hs" + "key-auth-", _LETTERS + "-_", 64),
    ],
    ids=[
        "sk",
        "gh",
        "pat",
        "slack",
        "slack-cookie",
        "google",
        "client",
        "access",
        "ts",
        "hs",
    ],
)
def test_a_random_key_goes_whole_with_the_start_of_another_format_in_it(
    prefix: str, letters: str, length: int
) -> None:
    rng = random.Random(prefix)
    starts = ["", "ey" + "J", "AK" + "IA", "AI" + "za", "s" + "k-", "gh" + "p_"]
    for start in [start for start in starts if set(start) <= set(letters)] * 60:
        body = "".join(rng.choices(letters, k=length - len(start)))
        place = rng.randrange(len(body))
        key = prefix + body[:place] + start + body[place:]
        escaped = re.sub(r"[+/=]", lambda sign: f"\\u{ord(sign[0]):04x}", key)
        for form in (key, key.replace("/", "\\/"), quote(key, safe=""), escaped):
            assert scrub_message(f"id {form} end") == "id [removed] end", place
            glued = f"id {form}\0x://u:{_PW}@h end"
            assert scrub_message(glued) == "id [removed] end", place


@pytest.mark.parametrize(
    ("prefix", "body"),
    [
        ("xapp" + "-", "1" * 10),
        ("AI" + "za", "a" * 20),
        ("GOC" + "SPX-", "a" * 20),
        ("ya" + "29.", "a" * 20),
        ("AGE-SEC" + "RET-KEY-", "A" * 20),
        ("ts" + "key-", "a" * 20),
        ("hs" + "key-", "a" * 20),
        ("s" + "k-", "a" * 20),
        ("gh" + "p_", "a" * 36),
        ("AK" + "IA", "A" * 16),
    ],
    ids=[
        "slack",
        "google",
        "google-client",
        "google-access",
        "age",
        "ts",
        "hs",
        "sk",
        "github",
        "aws",
    ],
)
def test_a_token_goes_from_its_least_length_on(prefix: str, body: str) -> None:
    assert scrub_message(f"id {prefix}{body} end") == "id [removed] end"
    shorter = f"id {prefix}{body[1:]} end"
    assert scrub_message(shorter) == shorter


@pytest.mark.parametrize(
    "start",
    [
        "w",
        "W",
        "9",
        "/",
        "+",
        "\\/",
        "\\:",
        "\\=",
        "\\+",
        "%2F",
        "%2b",
        "%3d",
        "\\u002B",
        "\\u002f",
        "\\x3d",
    ],
)
def test_the_secret_after_a_key_id_goes_whatever_it_starts_with(start: str) -> None:
    assert scrub_message(f"{_aws()}:{start}{_PW} end") == "[removed] end"
    assert scrub_message(f"{_aws()}%3A{start}{_PW} end") == "[removed] end"


@pytest.mark.parametrize(
    "rest",
    [
        " 481516:",
        " 481516=",
        " 481516 > ",
        " (481516): ",
        " 481516%3D",
        "[12345]:",
        " 481516 value:",
        " value 481516:",
    ],
)
def test_digits_before_a_separator_go_when_nothing_follows(rest: str) -> None:
    assert scrub_message(f"Invalid {_TOKEN}{rest}") == f"Invalid {_TOKEN}[removed]"


@pytest.mark.parametrize("number", ["1", "_12", "[0]", "2024"])
def test_a_number_of_a_name_stays(number: str) -> None:
    text = f"Enter {_PASSWORD}{number}:"
    assert scrub_message(text) == text
    assert scrub_message(f"{text} x") == f"{text} [removed]"


@pytest.mark.parametrize("escape", ["\\x1f", "\\xaf", "\\u00ad", "\\v", "%af"])
def test_an_escape_between_a_name_and_its_separator_hides_nothing(escape: str) -> None:
    text = f"{_PASSWORD}{escape}: {_PW}"
    assert scrub_message(text) == f"{_PASSWORD}{escape}: [removed]"


# scrub_message: properties and time

_FRAGMENTS = [
    _github(),
    _github_installation(),
    _aws(),
    _sk(),
    _slack(),
    _jwt(),
    _pem(),
    _pem_end(),
    "gh",
    "p_",
    "ghp_",
    "A" * 9,
    "AK" + "IA",
    "sk-",
    "xo" + "xb-",
    "eyJ",
    "-----BEGIN ",
    "PRIVATE KEY",
    "-----",
    "----",
    "\0",
    "\x1b[31m",
    "\x1b[0m",
    "\x1b[",
    "\x1b",
    "\u200b",
    "\u202e",
    "\ud800",
    _DIGEST,
    "@sha256:",
    "[removed]",
    "[remo",
    "ved]",
    "://",
    ":\\/\\/",
    "https://",
    "oci://h/i",
    "user:pw@",
    "@",
    "?",
    "=",
    " = ",
    "=>",
    '"',
    "'",
    '""',
    "''",
    '\\"',
    "\\",
    "\\\\",
    "\\n",
    "b'",
    "%22",
    "pass" + "word",
    "db_pass" + "word",
    "tok" + "en",
    "api" + "_key",
    ": ",
    "Bearer ",
    "Authorization: ",
    " ",
    "\n",
    "x",
    "1",
    "_",
    "-",
    "a" * 20,
]


def _after_words(words: int, pieces: list[str]) -> str:
    """Join the pieces behind some words, which bring the cut into the pieces."""
    return "a " * words + "".join(pieces)


_ANY_TEXT = st.builds(
    _after_words,
    st.sampled_from([0, 0, 200, 235, 249]),
    st.lists(st.one_of(st.sampled_from(_FRAGMENTS), st.text(max_size=3)), max_size=60),
)


@settings(
    max_examples=1500,
    deadline=None,
    database=None,
    suppress_health_check=list(HealthCheck),
)
@given(text=_ANY_TEXT)
def test_scrubbing_any_text_is_short_stable_and_clean(text: str) -> None:
    result = scrub_message(text)
    assert scrub_message(result) == result
    _assert_clean(result)
    assert all(
        character in "\t\n" or unicodedata.category(character) not in {"Cc", "Cs"}
        for character in result
    )


_HOSTILE_LENGTH = 250_000
_HOSTILE_LIMIT_SECONDS = 10.0
_MEMORY_LENGTH = 1_000_000
_MEMORY_LIMIT_BYTES = 20_000_000
_HOSTILE: dict[str, tuple[str, str]] = {
    "letters": ("", "a"),
    "spaced-words": ("", "a "),
    "scheme-separators": ("", "://"),
    "scheme-words": ("", "a://b "),
    "scheme-then-at-signs": ("https://", "@"),
    "scheme-then-letters": ("https://", "a"),
    "scheme-then-query-marks": ("https://h/", "?"),
    "at-signs": ("", "@"),
    "dashes": ("", "-"),
    "flags": ("", "--a"),
    "tags": ("", "<pass" + "word "),
    "tag-with-an-endless-attribute": ("<pass" + "word ", "a"),
    "names-with-blanks": ("", "pass" + "word  "),
    "name-then-blanks": ("pass" + "word", " "),
    "urls-with-a-token-user": ("", "x://tok" + "en:a@h "),
    "paths": ("", "/a"),
    "paths-with-queries": ("", "/a?b=c "),
    "path-then-question-marks": ("/", "?"),
    "names-then-digits": ("", "pass" + "word 1 "),
    "flags-then-nul": ("", "--" + "pass" + "word\0"),
    "urls-with-many-colons": ("", "x://h:1,"),
    "url-with-ports": ("x://", "h:1,"),
    "url-with-colons": ("x://", ":"),
    "bearer-then-nul": ("", "Bearer\0"),
    "flags-after-nul": ("", "\0-a"),
    "names-with-escapes": ("", "pass" + "word%5B"),
    "commas-after-quotes": ("", '", '),
    "names-then-value": ("", "pass" + "word value"),
    "bearer-then-blanks": ("Bearer", " "),
    "closing-characters": ("x://a@b", "),;x"),
    "flags-with-long-names": ("", "--" + "a" * 40),
    "tokens-then-glued-text": ("", "AK" + "IA" + "A" * 16),
    "names-with-underscores": ("", "pass" + "word_"),
    "names-with-digits": ("", "pass" + "word1"),
    "name-then-digits": ("pass" + "word", "1"),
    "name-then-numbers": ("pass" + "word", "_1"),
    "token-then-colons": ("AK" + "IA" + "A" * 16, ":a"),
    "name-then-underscores": ("pass" + "word", "_"),
    "name-then-signs": ("pass" + "word", "."),
    "names-with-signs": ("", "pass" + "word-"),
    "token-then-hidden-characters": (_sk(), "\0a"),
    "written-out-colour-introducers": ("", "\\x1b["),
    "unicode-escaped-slashes": ("", ":\\u002f\\u002f"),
    "key-header-prefixes": ("", "-----BEGIN "),
    "key-ends": ("", _pem_end()),
    "key-end-prefixes": ("", "-----END "),
    "key-end-dashes": ("-----END RSA PRIVATE KEY", "-"),
    "colour-introducers": ("", "\x1b["),
    "colour-unfinished": ("\x1b[", "0"),
    "colour-then-nul": ("\x1b[", "\0"),
    "urls-with-a-flag-before-nul": ("", "x://u:p-pass" + "word\0@h "),
    "urls-with-a-quoted-bearer": ("", "x://u:'Bearer\0@h "),
    "nul": ("", "\0"),
    "lone-surrogates": ("", "\ud800"),
    "token-prefixes": ("", "gh" + "p_"),
    "token-without-an-end": ("gh" + "p_", "a"),
    "sk-prefixes": ("", "s" + "k-"),
    "sk-without-an-end": ("s" + "k-", "a"),
    "jwt-prefixes": ("", "ey" + "J"),
    "jwt-unfinished": ("ey" + "J", "a"),
    "aws-prefixes": ("", "AK" + "IA"),
    "assignments": ("", "pass" + "word="),
    "spaced-assignments": ("", "pass" + "word = "),
    "names-with-five-signs": ("", "pass" + "word====="),
    "quoted-assignment-unclosed": ("pass" + 'word="', "a"),
    "quoted-assignment-unclosed-single": ("pass" + "word='", "a"),
    "quoted-assignment-escapes": ("pass" + 'word="', "\\"),
    "quoted-assignment-doubled-quotes": ("pass" + 'word="', '""'),
    "bytes-assignments": ("", "pass" + "word=b'"),
    "assignment-names": ("", "tok" + 'en\\": \\"'),
    "assignment-names-with-wide-gaps": ("", "tok" + 'en"' + " " * 17 + ":"),
    "escaped-quote-values": ("pass" + 'word=\\"', "a"),
    "compound-colons": ("", "x_pass" + "word: "),
    "authorization-schemes": ("", "Authorization: Token "),
    "authorization-backslashes": ("Authorization", "\\"),
    "escaped-url-separators": ("", ":\\\\/\\\\/"),
    "escaped-url-slashes": ("https:", "\\" * 3 + "/"),
    "jwt-with-base64-characters": ("ey" + "J", "+a/"),
    "bearer-words": ("", "Bearer "),
    "bearer-unfinished": ("Bearer ", "a"),
    "escaped-newlines": ("", "\\n"),
    "escaped-bytes": ("", "\\x"),
    "percent-escapes": ("", "%4"),
    "underscores": ("", "_"),
    "removed-markers": ("", "[removed]"),
}


@pytest.mark.parametrize("shape", sorted(_HOSTILE))
def test_scrubbing_a_long_hostile_text_stays_within_the_time_limit(shape: str) -> None:
    head, unit = _HOSTILE[shape]
    text = (head + unit * (_HOSTILE_LENGTH // len(unit) + 1))[:_HOSTILE_LENGTH]
    start = time.process_time()
    result = scrub_message(text)
    elapsed = time.process_time() - start
    assert len(result) <= MAX_MESSAGE_CHARS
    assert elapsed < _HOSTILE_LIMIT_SECONDS


def test_many_urls_before_one_name_do_not_each_search_for_it() -> None:
    unit = "x://u:'Bearer\0@h "
    text = unit * (_HOSTILE_LENGTH // len(unit)) + f"{_PASSWORD}={_PW}"
    start = time.process_time()
    result = scrub_message(text)
    assert time.process_time() - start < _HOSTILE_LIMIT_SECONDS
    assert _PW not in result


_MEMORY_SHAPES = {
    "quoted-value": (f'{_PASSWORD}="', "a"),
    "jwt": ("ey" + "J", "a"),
    "jwt-with-escaped-slashes": ("ey" + "J", "a\\/"),
    "sk": ("s" + "k-", "a"),
    "slack": ("xo" + "xb-", "a"),
    "token-then-hidden-characters": (_aws(), "\0a"),
    "token-then-colons": (_aws(), ":a"),
    "colour-code": ("\x1b[", "0"),
    "name-then-signs": (_PASSWORD, "."),
    "name-then-numbers": (_PASSWORD, "_1"),
    "url": ("https://", "a"),
}


@pytest.mark.parametrize("shape", _MEMORY_SHAPES)
def test_a_long_match_does_not_cost_memory_for_each_character(shape: str) -> None:
    head, unit = _MEMORY_SHAPES[shape]
    text = (head + unit * _MEMORY_LENGTH)[:_MEMORY_LENGTH]
    tracemalloc.start()
    try:
        scrub_message(text)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < _MEMORY_LIMIT_BYTES


# RunError


def test_an_error_is_frozen_and_takes_only_a_known_code() -> None:
    error = RunError(code=RunErrorCode.cycle)
    with pytest.raises(ValidationError):
        _assign(error, "exit_code", 1)
    with pytest.raises(ValidationError):
        RunError.model_validate({"code": "nope"})


_PROSE = "any text at all"
_FREE_TEXTS = (_PROSE, *("Zq7/" * count for count in (1, 10, 50)))


def _open_strings(schema: Any, path: str = "") -> list[str]:
    """Return where a schema accepts free text: no fixed list, and no pattern against it."""
    limited = bool(schema.keys() & {"enum", "const"}) or (
        "pattern" in schema
        and not any(re.search(schema["pattern"], text) for text in _FREE_TEXTS)
    )
    typed = {"type", "$ref", "anyOf", "oneOf", "allOf", "enum", "const"}
    found: list[str] = []
    if (
        (schema.get("type") == "string" and not limited)
        or not schema.keys() & typed
        or schema.get("additionalProperties", False) is not False
    ):
        found.append(path or "<root>")
    children = {
        f"{key}.{name}": item
        for key in ("properties", "patternProperties", "$defs")
        for name, item in schema.get(key, {}).items()
    }
    children |= {
        f"{key}[{index}]": item
        for key in ("anyOf", "oneOf", "allOf", "prefixItems")
        for index, item in enumerate(schema.get(key, []))
    }
    if "items" in schema:
        children["items"] = schema["items"]
    for name, item in children.items():
        found += _open_strings(item, f"{path}.{name}")
    return found


@pytest.mark.parametrize("event_type", list(RunEventType))
def test_no_event_has_a_field_for_free_text(event_type: RunEventType) -> None:
    assert _open_strings(RUN_EVENT_PAYLOADS[event_type].model_json_schema()) == []


class _Loose(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str


_LOOSE_TYPES: dict[str, Any] = {
    "str": str,
    "not-blank": Name,
    "any-pattern": Annotated[str, StringConstraints(pattern="^.{0,500}$")],
    "no-blanks": Annotated[str, StringConstraints(pattern=r"^\S{100,500}$")],
    "base64": Annotated[str, StringConstraints(pattern="^[A-Za-z0-9+/=_.-]{1,500}$")],
    "short": Annotated[str, StringConstraints(pattern=r"^\S{1,20}$")],
    "token-length": Annotated[str, StringConstraints(pattern=r"^\S{20,100}$")],
    "optional": str | None,
    "union": int | str,
    "list": list[str],
    "bare-list": list,
    "bare-tuple": tuple,
    "tuple": tuple[int, str],
    "dict": dict[str, int],
    "dict-with-patterned-keys": dict[Slug, str],
    "nested-model": _Loose,
    "any": Any,
    "object": object,
    "list-of-any": list[Any],
    "json": JsonValue,
    "bytes": bytes,
}


@pytest.mark.parametrize("name", _LOOSE_TYPES)
def test_the_free_text_check_finds_each_kind_of_loose_field(name: str) -> None:
    model = create_model(
        "Model", __config__=ConfigDict(extra="forbid"), field=(_LOOSE_TYPES[name], ...)
    )
    assert _open_strings(model.model_json_schema()) != []


@pytest.mark.parametrize(
    "build",
    [
        lambda: RunFailedPayload(
            error=RunError.model_construct(code=RunErrorCode.cycle, exception=_PROSE)
        ),
        lambda: RunFailedPayload(
            error=RunError(code=RunErrorCode.cycle).model_copy(
                update={"nodes": (_PROSE,)}
            )
        ),
        lambda: RunError(
            code=RunErrorCode.cycle,
            definitions=(
                RunErrorDefinition.model_construct(kind="agents", slug=_PROSE),
            ),
        ),
        lambda: RunStartedPayload(
            definitions=(
                RunDefinitionRef.model_validate(_REF).model_copy(
                    update={"slug": _PROSE}
                ),
            )
        ),
    ],
    ids=["constructed-error", "copied-error", "constructed-definition", "copied-ref"],
)
def test_a_part_that_skipped_validation_is_refused(
    build: Callable[[], BaseModel],
) -> None:
    with pytest.raises(ValidationError):
        build()


# Event vocabulary

_EVENT_TYPES = {
    "run.started",
    "run.refused",
    "run.succeeded",
    "run.failed",
    "run.cancelled",
    "run.paused",
    "run.resumed",
    "run.pause_expired",
    "run.pause_cancelled",
    "run.killed",
    "step.started",
    "step.succeeded",
    "step.failed",
    "step.skipped",
    "turn.finished",
}
_ERROR_CODES = {
    "no_executor",
    "not_bound",
    "definition_changed",
    "invalid_reference",
    "cycle",
    "too_large",
    "too_deep",
    "project_archived",
    "step_failed",
    "executor_error",
    "timed_out",
    "outcome_unknown",
    "output_too_large",
    "turn_limit",
    "fork_source_gone",
    "interrupted",
    "history_lost",
    "terminated",
    "engine_error",
    "killed",
}


def test_the_event_types_and_error_codes_are_the_fixed_lists() -> None:
    assert {member.value for member in RunEventType} == _EVENT_TYPES
    assert {member.value for member in RunErrorCode} == _ERROR_CODES
    assert all(member.name == member.value for member in RunErrorCode)
    assert all(member.name == member.value.replace(".", "_") for member in RunEventType)


def test_every_event_type_has_a_payload_model_and_the_mapping_is_read_only() -> None:
    names = {event: model.__name__ for event, model in RUN_EVENT_PAYLOADS.items()}
    assert names == {
        event: re.sub(r"[._]", "", event.value.title()) + "Payload"
        for event in RunEventType
    }
    writable = cast("Any", RUN_EVENT_PAYLOADS)
    with pytest.raises(TypeError):
        writable[RunEventType.run_started] = RunFailedPayload


_ERROR: dict[str, object] = {
    "code": "step_failed",
    "definitions": [{"kind": "agents", "slug": "reviewer"}],
    "nodes": ["a"],
}
_REF = {
    "kind": "workflows",
    "slug": "main-flow",
    "id": "workflow-" + _ID_BODY,
    "version": 3,
}
_PAUSE: dict[str, object] = {"pause_id": "pause-a" + "1" * 23, "kind": "question"}
_OBJECT_REF: dict[str, object] = {
    "key": "runs/run-a" + "1" * 23 + "/pause-0",
    "mac": _MAC,
    "size": 7,
}
# Each example names every field that a dump writes, so it comes back unchanged.
_EXAMPLES: dict[RunEventType, dict[str, object]] = {
    RunEventType.run_started: {"request_mac": _MAC, "definitions": [_REF]},
    RunEventType.run_refused: {
        "request_mac": _MAC,
        "error": {"code": "invalid_reference", "definitions": [], "nodes": []},
        "fields": ["task_id", "parent_run_id"],
    },
    RunEventType.run_succeeded: {},
    RunEventType.run_failed: {"request_mac": _MAC, "error": _ERROR},
    RunEventType.run_cancelled: {"request_mac": _MAC},
    RunEventType.run_paused: _PAUSE | {"prompt_ref": _OBJECT_REF},
    RunEventType.run_resumed: _PAUSE
    | {"verdict": "answered", "answer_ref": _OBJECT_REF},
    RunEventType.run_pause_expired: _PAUSE,
    RunEventType.run_pause_cancelled: _PAUSE,
    RunEventType.run_killed: {
        "error": {"code": "killed", "definitions": [], "nodes": ["a"]}
    },
    RunEventType.step_started: {},
    RunEventType.step_succeeded: {"attempts": 2, "output_bytes": 10},
    RunEventType.step_failed: {"attempts": 0, "output_bytes": 0, "error": _ERROR},
    RunEventType.step_skipped: {},
    RunEventType.turn_finished: {"turn": 1, "tool_calls": 0},
}
_FIRST_TYPES = [
    RunEventType.run_started,
    RunEventType.run_refused,
    RunEventType.run_failed,
    RunEventType.run_cancelled,
]
_LATER_TYPES = [event for event in RunEventType if event not in _FIRST_TYPES]


def _dump(model: BaseModel) -> dict[str, Any]:
    return model.model_dump(mode="json", exclude_none=True)


@pytest.mark.parametrize("event_type", list(RunEventType))
def test_a_payload_survives_a_dump_and_a_json_round_trip(
    event_type: RunEventType,
) -> None:
    example = _EXAMPLES[event_type]
    payload = RUN_EVENT_PAYLOADS[event_type].model_validate(example)
    assert _dump(payload) == example
    stored = json.loads(json.dumps(_dump(payload)))
    assert _dump(RUN_EVENT_PAYLOADS[event_type].model_validate(stored)) == example


@pytest.mark.parametrize("event_type", list(RunEventType))
def test_a_payload_is_frozen_and_refuses_unknown_fields(
    event_type: RunEventType,
) -> None:
    model = RUN_EVENT_PAYLOADS[event_type]
    payload = model.model_validate(_EXAMPLES[event_type])
    with pytest.raises(ValidationError):
        _assign(payload, "anything", 1)
    with pytest.raises(ValidationError):
        model.model_validate(_EXAMPLES[event_type] | {"extra": 1})
    assert hash(payload) == hash(model.model_validate(_EXAMPLES[event_type]))


@pytest.mark.parametrize("event_type", list(RunEventType))
def test_a_payload_refuses_a_field_that_names_a_credential(
    event_type: RunEventType,
) -> None:
    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        RUN_EVENT_PAYLOADS[event_type].model_validate(
            _EXAMPLES[event_type] | {"api" + "_key": "x"}
        )


def test_no_field_of_any_payload_names_a_credential() -> None:
    models: list[type[BaseModel]] = [
        *RUN_EVENT_PAYLOADS.values(),
        RunError,
        RunErrorDefinition,
        RunDefinitionRef,
    ]
    names = {name for model in models for name in model.model_fields}
    assert {"request_mac", "error", "definitions", "attempts"} <= names
    assert [name for name in names if is_forbidden_key(name)] == []


@pytest.mark.parametrize("event_type", _FIRST_TYPES)
def test_an_event_that_can_be_the_first_accepts_the_request_mac(
    event_type: RunEventType,
) -> None:
    model = RUN_EVENT_PAYLOADS[event_type]
    without = {k: v for k, v in _EXAMPLES[event_type].items() if k != "request_mac"}
    assert model.model_validate(without).model_dump()["request_mac"] is None
    assert _dump(model.model_validate(without)) == without
    with_mac = model.model_validate(without | {"request_mac": _MAC})
    assert with_mac.model_dump()["request_mac"] == _MAC


@pytest.mark.parametrize("event_type", _LATER_TYPES)
def test_an_event_that_cannot_be_the_first_refuses_the_request_mac(
    event_type: RunEventType,
) -> None:
    with pytest.raises(ValidationError):
        RUN_EVENT_PAYLOADS[event_type].model_validate(
            _EXAMPLES[event_type] | {"request_mac": _MAC}
        )


@pytest.mark.parametrize(
    "mac",
    [
        "",
        "0123456789abcdef" * 4,
        ":" + "0" * 64,
        "key:" + "0" * 63,
        "key:" + "0" * 65,
        "key:" + "A" * 64,
        "key:" + "g" * 64,
        "key:" + "0" * 64 + "\n",
        "key " + "0" * 64,
        "k" * 65 + ":" + "0" * 64,
        "ke y:" + "0" * 64,
        "key:" + "0" * 64 + ":" + "0" * 64,
        5,
    ],
)
def test_a_malformed_request_mac_is_refused(mac: object) -> None:
    with pytest.raises(ValidationError):
        RunStartedPayload.model_validate({"definitions": [], "request_mac": mac})


@pytest.mark.parametrize("key_id", ["k", "a.b_c-D9", "k" * 64])
def test_a_request_mac_accepts_every_key_id_character(key_id: str) -> None:
    mac = key_id + ":" + "f" * 64
    assert RunStartedPayload.model_validate({"definitions": [], "request_mac": mac})


# What an error may say


def test_an_error_from_an_exception_keeps_its_type_and_none_of_its_text() -> None:
    try:
        raise ConnectionError(_PW, _GH)
    except ConnectionError as caught:
        error = RunError.from_exception(RunErrorCode.executor_error, caught)
    assert _dump(error) == {
        "code": "executor_error",
        "definitions": [],
        "nodes": [],
        "exception": "ConnectionError",
    }


@pytest.mark.parametrize(
    "name",
    ["Fehler\u00fc", "a b", "a.B", "9Error", "x" * 129, "", "A\n", _GH],
    ids=ascii,
)
def test_an_error_leaves_out_a_type_name_that_the_field_would_refuse(name: str) -> None:
    error = RunError.from_exception(RunErrorCode.cycle, type(name, (Exception,), {})())
    assert error.exception is None


def test_an_error_carries_its_facts_in_typed_fields() -> None:
    facts: dict[str, object] = {
        "code": "not_bound",
        "definitions": [{"kind": "agents", "slug": "reviewer"}],
        "nodes": ["build", "outer/inner"],
        "exit_code": -9,
        "exception": "TimeoutError",
    }
    error = RunError.model_validate(facts)
    assert _dump(error) == facts
    assert RunError.model_validate_json(json.dumps(facts)) == error


@pytest.mark.parametrize(
    "change",
    [
        {"nodes": ["a b"]},
        {"nodes": ["Upper"]},
        {"nodes": ["a//b"]},
        {"nodes": ["a/b/c/d/e/f"]},
        {"exit_code": 2**32},
        {"exit_code": -(2**31) - 1},
        {"exit_code": True},
        {"exit_code": "1"},
        {"exception": "Error: " + _PW},
        {"exception": "x" * 129},
        {"exception": "a.B"},
        {"exception": "9Error"},
        {"definitions": [{"kind": "agents", "slug": "a b"}]},
        {"definitions": [{"kind": "agents"}]},
        {"definitions": [{"kind": "agents", "slug": "a", "name": "x"}]},
        {"message": "free text"},
    ],
    ids=repr,
)
def test_an_error_refuses_a_malformed_fact(change: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        RunError.model_validate({"code": "step_failed"} | change)


@pytest.mark.parametrize(
    "facts",
    [
        {"nodes": ["a/b/c/d/e"]},
        {"nodes": ["/".join(["s" * 63] * 5)]},
        {"exit_code": -(2**31)},
        {"exit_code": 2**32 - 1},
        {"exception": "x" * 128},
        {"exception": "_S3Error"},
        {"exception": "HTTP2_Error"},
    ],
    ids=[
        "five-levels",
        "longest-path",
        "least-exit-code",
        "greatest-exit-code",
        "longest-name",
        "name-with-a-leading-underscore",
        "name-with-a-digit-and-an-underscore",
    ],
)
def test_an_error_accepts_its_limits(facts: dict[str, object]) -> None:
    error = RunError.model_validate({"code": "step_failed"} | facts)
    assert facts.items() <= _dump(error).items()


def test_the_schema_states_the_limits_that_validators_enforce() -> None:
    error = RunError.model_json_schema()["properties"]
    assert (error["definitions"]["maxItems"], error["nodes"]["maxItems"]) == (20, 20)
    refused = RunRefusedPayload.model_json_schema()["properties"]
    assert refused["fields"]["uniqueItems"] is True
    for model_cls, field in (
        (run_events.RunPausedPayload, "prompt_ref"),
        (run_events.RunResumedPayload, "answer_ref"),
    ):
        variants = model_cls.model_json_schema()["properties"][field]["anyOf"]
        obj = next(v for v in variants if v.get("type") == "object")
        assert obj["additionalProperties"] is False
        assert obj["required"] == ["key", "mac", "size"]
        assert (
            obj["properties"]["key"]["pattern"] == run_events._RUN_OBJECT_KEY_RE.pattern
        )
        assert (
            obj["properties"]["key"]["maxLength"] == run_events.RUN_OBJECT_KEY_MAX_LEN
        )
        assert (
            obj["properties"]["mac"]["pattern"] == f"^{run_events._OBJECT_MAC.pattern}$"
        )
        assert obj["properties"]["size"]["minimum"] == 0
        assert obj["properties"]["size"]["maximum"] == run_events.MAX_COUNT


def test_an_error_keeps_the_first_twenty_definitions_and_nodes() -> None:
    error = RunError.model_validate(
        {
            "code": "cycle",
            "definitions": [{"kind": "agents", "slug": f"a{i}"} for i in range(500)],
            "nodes": [f"n{i}" for i in range(500)],
        }
    )
    assert [item.slug for item in error.definitions] == [f"a{i}" for i in range(20)]
    assert error.nodes == tuple(f"n{i}" for i in range(20))


def test_the_slug_part_of_a_node_path_has_the_pattern_of_a_slug() -> None:
    assert Slug.__metadata__[0].pattern == f"^{run_events._SLUG}$"


# The references of run.started


def _largest_reference(index: int) -> dict[str, object]:
    return {
        "kind": "instruction_profiles",
        "slug": "s" * 63,
        "id": "profile-" + _ID_BODY,
        "version": 2**31 - 1 - index,
    }


def _started(count: int) -> dict[str, object]:
    return {
        "request_mac": "k" * 64 + ":" + "f" * 64,
        "definitions": [_largest_reference(i) for i in range(count)],
    }


def test_the_largest_started_payload_fits_the_stored_size() -> None:
    payload = _started(MAX_RUN_DEFINITIONS)
    assert len(RunStartedPayload.model_validate(payload).definitions) == 350
    stored = json.dumps(
        _dump(RunStartedPayload.model_validate(payload)), separators=(", ", ": ")
    )
    assert len(stored.encode()) <= 65_536


def test_one_reference_more_than_the_cap_is_refused() -> None:
    with pytest.raises(ValidationError):
        RunStartedPayload.model_validate(_started(MAX_RUN_DEFINITIONS + 1))
    assert RunStartedPayload.model_validate(_started(0))


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "tasks"},
        {"kind": ""},
        {"slug": "Upper"},
        {"slug": "-x"},
        {"slug": "s" * 64},
        {"slug": "run-" + _ID_BODY},
        {"id": "workflow-" + _ID_BODY.upper()},
        {"id": "run-" + _ID_BODY},
        {"id": "agent-" + _ID_BODY},
        {"kind": "agents", "id": "agents-" + _ID_BODY},
        {"id": "-" + _ID_BODY},
        {"id": "workflow-" + "1" * 24},
        {"id": "workflow-" + _ID_BODY + "x"},
        {"id": "workflow-any text workflow-" + _ID_BODY},
        {"id": "workflow-" + _ID_BODY + "\n"},
        {"version": 0},
        {"version": -1},
        {"version": 2**31},
        {"version": True},
        {"version": "3"},
        {"version": 3.0},
        {"extra": 1},
    ],
    ids=repr,
)
def test_a_malformed_definition_reference_is_refused(change: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        RunDefinitionRef.model_validate(_REF | change)


@pytest.mark.parametrize("version", [1, 2**31 - 1])
def test_a_definition_version_accepts_its_bounds(version: int) -> None:
    assert (
        RunDefinitionRef.model_validate(_REF | {"version": version}).version == version
    )


@pytest.mark.parametrize(
    ("kind", "prefix"),
    [
        ("integrations", "integ"),
        ("logical_models", "model"),
        ("instruction_profiles", "profile"),
        ("variants", "variant"),
        ("agents", "agent"),
        ("blocks", "block"),
        ("workflows", "workflow"),
    ],
)
def test_a_reference_takes_only_ids_of_its_own_kind(kind: str, prefix: str) -> None:
    assert len(get_args(KindName)) == 7, "add the new kind above"
    good = _REF | {"kind": kind, "id": f"{prefix}-{_ID_BODY}"}
    assert RunDefinitionRef.model_validate(good).kind == kind
    other = "block" if prefix == "agent" else "agent"
    with pytest.raises(ValidationError, match="does not belong to this kind"):
        RunDefinitionRef.model_validate(good | {"id": f"{other}-{_ID_BODY}"})


# run.refused


@pytest.mark.parametrize("code", [c for c in RunErrorCode if c != RunErrorCode.killed])
def test_fields_are_set_exactly_when_the_code_is_invalid_reference(
    code: RunErrorCode,
) -> None:
    error = {"code": code.value}
    needs_fields = code == RunErrorCode.invalid_reference
    with_fields = {"error": error, "fields": ["task_id"]}
    without_fields = {"error": error}
    if needs_fields:
        assert RunRefusedPayload.model_validate(with_fields).fields == ("task_id",)
        with pytest.raises(ValidationError):
            RunRefusedPayload.model_validate(without_fields)
        with pytest.raises(ValidationError):
            RunRefusedPayload.model_validate(without_fields | {"fields": []})
    else:
        assert RunRefusedPayload.model_validate(without_fields).fields == ()
        assert _dump(RunRefusedPayload.model_validate(without_fields))["fields"] == []
        with pytest.raises(ValidationError):
            RunRefusedPayload.model_validate(with_fields)


@pytest.mark.parametrize(
    "fields",
    [["task_id", "task_id"], ["workflow_id"], ["Task_id"], [1]],
    ids=repr,
)
def test_a_refusal_names_each_reference_field_once_and_no_other(
    fields: list[object],
) -> None:
    with pytest.raises(ValidationError):
        RunRefusedPayload.model_validate(
            {"error": {"code": "invalid_reference"}, "fields": fields}
        )


# Counts


@pytest.mark.parametrize(
    ("event_type", "field", "least"),
    [
        (RunEventType.step_succeeded, "attempts", 0),
        (RunEventType.step_succeeded, "output_bytes", 0),
        (RunEventType.step_failed, "attempts", 0),
        (RunEventType.step_failed, "output_bytes", 0),
        (RunEventType.turn_finished, "turn", 1),
        (RunEventType.turn_finished, "tool_calls", 0),
    ],
)
def test_a_count_accepts_its_bounds_and_refuses_anything_else(
    event_type: RunEventType, field: str, least: int
) -> None:
    model = RUN_EVENT_PAYLOADS[event_type]
    base = _EXAMPLES[event_type]
    for good in (least, 2**53 - 1):
        assert getattr(model.model_validate(base | {field: good}), field) == good
    for bad in (least - 1, -1, 2**53, True, False, "1", 1.0, None, [1]):
        with pytest.raises(ValidationError):
            model.model_validate(base | {field: bad})


# The text of an error does not hold the rejected input

_MARKER = "zz-marker-" + "7391"


def test_a_refused_type_name_is_not_in_the_error() -> None:
    with pytest.raises(ValidationError, match="looks like a credential") as info:
        RunError.model_validate({"code": "cycle", "exception": _GH})
    assert _GH not in str(info.value)
    assert _GH not in str(info.value.errors(include_input=False))


@pytest.mark.parametrize(
    ("event_type", "change"),
    [
        (RunEventType.run_started, {"request_mac": _MARKER}),
        (RunEventType.run_started, {"definitions": [_REF | {"slug": _MARKER.upper()}]}),
        (RunEventType.run_started, {"definitions": [_REF | {"version": _MARKER}]}),
        (RunEventType.run_started, {"definitions": [_MARKER]}),
        (RunEventType.run_refused, {"error": {"code": _MARKER}}),
        (RunEventType.run_refused, {"fields": [_MARKER]}),
        (RunEventType.run_failed, {"error": {"code": _MARKER}}),
        (RunEventType.run_failed, {"error": _MARKER}),
        (RunEventType.step_succeeded, {"attempts": _MARKER}),
        (RunEventType.step_failed, {"output_bytes": _MARKER}),
        (RunEventType.turn_finished, {"turn": _MARKER}),
        (RunEventType.step_started, {"extra": _MARKER}),
        (RunEventType.run_paused, {"extra": _MARKER}),
        (RunEventType.run_resumed, {"verdict": _MARKER}),
        (RunEventType.run_killed, {"extra": _MARKER}),
    ],
    ids=repr,
)
def test_the_text_of_a_payload_error_does_not_hold_the_rejected_value(
    event_type: RunEventType, change: dict[str, object]
) -> None:
    with pytest.raises(ValidationError) as info:
        RUN_EVENT_PAYLOADS[event_type].model_validate(_EXAMPLES[event_type] | change)
    shown = str(info.value).lower()
    assert _MARKER not in shown
    listed = json.dumps(info.value.errors(include_input=False), default=str).lower()
    assert _MARKER not in listed


# RunEventRecord, node paths and run object keys


def test_is_node_path_checks_depth_and_slug_format() -> None:
    assert run_events.is_node_path("step-1")
    assert run_events.is_node_path("a/b/c/d/e")
    for bad in ("", "/a", "a/", "a//b", "a/b/c/d/e/f", "Step", "a/b c", "../a"):
        assert not run_events.is_node_path(bad), bad


def test_is_run_object_key_checks_format_traversal_and_run_id() -> None:
    run_id = "run-a" + "1" * 23
    other_id = "run-b" + "2" * 23
    good = f"runs/{run_id}/steps/a/detail-" + "a" * 64
    assert run_events.is_run_object_key(good)
    assert run_events.is_run_object_key(good, run_id)
    assert not run_events.is_run_object_key(good, other_id)
    for bad in (
        "",
        "events/1",
        f"runs/{run_id}/",
        f"runs/{run_id}/../other/x",
        f"runs/{run_id}/./x",
        f"runs/{run_id}/a//b",
        f"runs/not-a-run-id/detail-{'a' * 64}",
        f"runs/{run_id}/UPPER",
        f"runs/{run_id}/" + "a" * 600,
    ):
        assert not run_events.is_run_object_key(bad), bad


@pytest.mark.parametrize("event_type", list(RunEventType))
def test_run_event_record_accepts_every_event_type_and_rejects_model_construct(
    event_type: RunEventType,
) -> None:
    run_id = "run-a" + "1" * 23
    example = _EXAMPLES[event_type]
    record = run_events.RunEventRecord(
        seq=1,
        event_type=event_type,
        node_key="step-a/sub-1",
        payload=RUN_EVENT_PAYLOADS[event_type].model_validate(example),
        payload_object_key=f"runs/{run_id}/detail-" + "0" * 64,
    )
    assert record.event_type is event_type
    assert record.seq == 1
    assert run_events.RunEventRecord.model_validate(record.model_dump()) == record
    assert (
        run_events.RunEventRecord.model_validate_json(record.model_dump_json())
        == record
    )

    # Also accepts raw dict payload (e.g. JSON deserialization).
    from_dict = run_events.RunEventRecord.model_validate(
        {
            "seq": 2,
            "event_type": event_type.value,
            "node_key": "step-a",
            "payload": example,
        }
    )
    assert isinstance(from_dict.payload, RUN_EVENT_PAYLOADS[event_type])

    # Rejects unknown fields in payload dict.
    for extra_field in ("message", "response_body", "traceback", "tool_output"):
        with pytest.raises(ValidationError):
            run_events.RunEventRecord.model_validate(
                {
                    "seq": 3,
                    "event_type": event_type.value,
                    "payload": example | {extra_field: "secret"},
                }
            )


def test_run_event_record_rejects_unvalidated_model_construct_payload() -> None:
    bad_payload = run_events.StepSucceededPayload.model_construct(
        attempts=-1, output_bytes=cast("Any", "not-an-int")
    )
    with pytest.raises(ValidationError):
        run_events.RunEventRecord(
            seq=1,
            event_type=RunEventType.step_succeeded,
            payload=bad_payload,
        )

    injected = run_events.StepStartedPayload.model_construct()
    object.__setattr__(injected, "message", "leaked")
    with pytest.raises(ValidationError):
        run_events.RunEventRecord(
            seq=1,
            event_type=RunEventType.step_started,
            payload=injected,
        )

    with pytest.raises(ValidationError):
        run_events.RunEventRecord(
            seq=0,
            event_type=RunEventType.step_started,
            payload=run_events.StepStartedPayload(),
        )

    with pytest.raises(ValidationError):
        run_events.RunEventRecord(
            seq=1,
            event_type=RunEventType.step_started,
            node_key="a/b/c/d/e/f",
            payload=run_events.StepStartedPayload(),
        )

    with pytest.raises(ValidationError):
        run_events.RunEventRecord(
            seq=1,
            event_type=RunEventType.step_started,
            payload=run_events.StepStartedPayload(),
            payload_object_key="events/1",
        )
