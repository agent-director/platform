"""The events a run records, and the scrubbing of text that may hold a credential.

The payload models have no field for free text. The text of an exception, a command
or a server can hold a credential in a form that no pattern knows, and events are
stored unencrypted, so it belongs in an encrypted object. The database write path
and the records import validate every event against these models.

A run records an event when it or one of its steps starts, ends or is skipped, when it
pauses or a pause ends, and after each turn of an agent. A run that ends also ends its
open pauses, and `run.killed` and `run.failed` stand for all of them. The event type is
stored beside the payload, not inside it: `RUN_EVENT_PAYLOADS` maps each type to the
model of its payload. To write an event, dump the payload with
`model_dump(mode="json", exclude_none=True)`. To read one, validate the stored payload
with the model of its type.

Payload models refuse unknown fields and error codes, so an older reader refuses an
event with a newer one. Later changes may only add event types, optional fields and
error codes. The path of the step that an event is about is stored in the event's own
node key. In a payload, only `error.nodes` holds paths of steps.
"""

import re
import string
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator, Mapping
from enum import StrEnum
from itertools import accumulate
from types import MappingProxyType
from typing import Annotated, Any, Final, Literal, Self, TypeVar

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    SerializeAsAny,
    StringConstraints,
    WithJsonSchema,
    model_validator,
)

from contracts.definitions import (
    _SECRET_VALUE_PATTERNS,
    GuardedModel,
    KindName,
    Slug,
)
from contracts.pauses import (
    PAUSE_KIND_VERDICTS,
    PauseAnswerVerdict,
    PauseId,
    PauseKind,
    _Ref,
)
from contracts.run_types import (
    _OBJECT_MAC,
    MAX_COUNT,
    Count,
    DefinitionVersion,
    ObjectRef,
)
from contracts.text import INVISIBLE as _INVISIBLE
from contracts.uids import CUID2_BODY_PATTERN, FIRST_PARTY_PREFIXES

MAX_MESSAGE_CHARS: Final = 500
"""The longest text `scrub_message` returns."""

MAX_RUN_DEFINITIONS: Final = 350
"""The most definitions one `run.started` event may list.

With the longest kind name, a 63-character slug, a 10-digit version and a
`request_mac`, 350 entries stay under the 65,536 bytes that a payload in the
table may take.
"""

# Scrubbing

_REMOVED = "[removed]"
_MAX_ROUNDS = 8
# The start of a terminal code, also written out as in `\x1b[0m` and `^[[0m`.
_ESCAPE_START = r"(?:\x1b|\^\[|\\(?:x1b|u001b|u\{1b\}|033|e))"
# A code that was cut short must not take the first letter of a name or a token with it,
# or a separator, except a `:` between two digits, which a whole code can hold. Of all
# names and tokens, only `master_key` and `hskey-` start with a last letter of the long
# form, and the short form leaves the `A` of `\x1b(Api_key`. A NUL stands for a control
# character or another code inside this one.
_COLOUR_CODE = re.compile(
    rf"(?:{_ESCAPE_START}\0*\[|\x9b)\0*+\??"
    r"(?:[\d;\0]++|(?<=\d)::?(?=\d))*+(?:[JKl]|h(?!skey-)|m(?!aster))"
    rf"|{_ESCAPE_START}\0*[()]\0*"
    r"(?-i:0|A(?!(?i:pi|ccess|ccount|uth|KIA|SIA|Iza|GE-))|B(?!(?i:earer|asic)))",
    re.IGNORECASE,
)
# Tab and newline stay, and the two characters that can start a terminal code are left
# for `_HIDDEN`.
_PLAIN_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1a\x1c-\x1f\x7f-\x9a\x9c-\x9f]")
# What is left of control characters and colour codes once each is a NUL.
_HIDDEN = re.compile(r"[\0\x1b\x9b]+")
_KEY_BEGIN = re.compile(r"-{4,5} ?BEGIN [A-Z0-9 ]*PRIVATE KEY", re.IGNORECASE)
_KEY_END = re.compile(r"-{4,5} ?END [A-Z0-9 ]*PRIVATE KEY", re.IGNORECASE)
# A word with a URL in it. The slashes may be escaped as in JSON, and there can be one
# only, because functions that clean up a path turn `//` into `/`. A match starts only
# at the start of a word, which keeps the search linear.
_SLASH = r"\\{0,8}(?:/|(?<=\\)u002[fF])"
_WORD_WITH_URL = re.compile(rf"(?<!\S)(?P<scheme>\S*?):{_SLASH}{_SLASH}?(?P<rest>\S*)")
# A word with a query, as in the `url: /x?sig=1` of HTTP libraries. The rule for names
# can already have removed the part with the `=`.
_WORD_WITH_QUERY = re.compile(
    r"(?<!\S)[^\s?]*+\?(?=\S*(?:=|%3[dD]|\\(?:u003|x3)[dD]|\S \[removed|\[removed))\S*"
)
_SCHEME_CHARS = string.ascii_letters + string.digits + "+.-"
# A `:` after a host that no port follows. A library can have cut the `@` out, as
# Pydantic does with a long value in an error. One slash is not enough, because
# `-v /src:/app:ro` has it too.
_LOGIN_WITHOUT_AT = re.compile(
    rf":{_SLASH}{_SLASH}[^/?#\[\]:\"']*(?::\d{{1,5}}(?!\w)[^/?#\[\]:\"']*)*+"
    r":[^/?#\"'()<>\[\]{},;:.\\]"
)
_PLAIN_USERINFO = re.compile(r"[^/?#,;&=@]*@")
_CLOSERS = "\"'`)]},;:.>\\"
# A percent-encoded or escaped `+`, `/`, `:` or `=`, as in a Slack cookie.
_ENCODED_SIGN = r"\\[+/:=]|(?:%|\\(?:u00|x))(?:2[BbFf]|3[AaDd])"
# What is glued to a token goes with it: it can be the rest of a longer token that
# starts in the same way, or the secret of `id:secret`.
_TOKEN_REST = (
    rf"(?:[A-Za-z0-9._~+/=-]++|{_ENCODED_SIGN}"
    rf"|:(?=[A-Za-z0-9._~+/=:-]|{_ENCODED_SIGN}))*+"
)
# Each pattern matches the least length only, with the characters that its format has
# there, and the possessive `_TOKEN_REST` takes the rest: a repeated group without an
# upper limit that can backtrack costs memory for each character.
_TOKENS = tuple(
    re.compile(pattern + _TOKEN_REST)
    for pattern in (
        r"gh[pousr]_[A-Za-z0-9._-]{36}",
        r"github_pat_[A-Za-z0-9_]{22}",
        rf"(?:xox[a-z]|xapp)-(?:[A-Za-z0-9+/-]|{_ENCODED_SIGN}){{10}}",
        r"A[KS]IA[0-9A-Z]{16}",
        r"(?:AIza|GOCSPX-)[A-Za-z0-9_-]{20}",
        r"ya29\.[A-Za-z0-9._-]{20}",
        r"AGE-SECRET-KEY-[A-Z0-9-]{20}",
        r"[th]skey-[A-Za-z0-9_-]{20}",
        r"tk_[0-9a-f]{40}",
        # The base64 of a compact JSON object starts with `eyJ` when its first key starts
        # with a letter, and can hold `+` and `/`.
        rf"eyJ(?:[A-Za-z0-9_+/-]|{_ENCODED_SIGN}){{17}}",
        # Not the id of a task.
        r"(?<!\bta)sk-[A-Za-z0-9_-]{20}",
    )
)
_NAMES = (
    r"(?:passwords?|passwd|pwd|passphrase|(?<=[_-])pass|secrets?|token|credentials?"
    r"|(?:api|access|private|secret|account|auth|master|encryption|signing"
    r"|subscription)"
    r"(?:[^\w:=>]|_){0,2}keys?"
    r"|signature|authorization|cookies?|bearer|input_value"
    # Only as a key, because `['gh', 'auth', 'status']` is harmless.
    r"|(?<=[\"'])(?:auth|input)(?=[\\\"']{1,9}\s*+[:=]))"
    # A number or an index, as in `password_2` and `password[0]`.
    r"(?:[._-]?\d{1,4}+(?!\d)|\[\d{1,4}\])?+"
)
# A `:`, `=` or `>` in percent-encoded or escaped form.
_ENCODED = r"(?:%3[ade]|\\u003[ade]|\\x3[ade])"
_NAME = re.compile(rf"{_NAMES}|basic", re.IGNORECASE)
# Any signs and blanks, also escaped, between a name and its separator. The `\v` of
# `password\value` is not an escape.
_ESCAPE = r"\\(?:[abfnrt]|v(?!alue)|x[0-9a-f]{2}|u[0-9a-f]{4})|%[0-9a-f]{2}"
_GAP = rf"(?:(?!{_ENCODED})(?:{_ESCAPE}|[^\w:=>]|_))*+"
_GAP_WITH_DIGITS = rf"(?:(?!{_ENCODED})(?:{_ESCAPE}|[^\w:=>]|[\d_]))*+"
_SEPARATOR = rf"(?:[:=>]{{1,3}}|{_ENCODED})"
# What announces a credential. Everything after it is removed, because finding where a
# value ends means guessing at quotes, escapes and line breaks, and a wrong guess shows
# the rest of the value or the next one. The kept part ends at the name and its
# separator: anything after them can be the value.
_ANNOUNCED = re.compile(
    r"(?:"
    # `("name", "x")` or `("name", ["x"])`, as in a list of headers.
    rf"{_NAMES}[\s\\\"')\]]{{0,9}}(?<=[\"'])\s*+,"
    r"(?=(?:\\[rnt]|[\s\[({])*+[a-z]{0,2}\\{0,8}[\"'])[ \t]{0,40}"
    r"|(?:bearer|basic)\s++(?=\S{16})"
    r"|(?<=[\"'])(?:bearer|basic)\s++"
    # `name = x`, `"name": x`, `(name)=(x)`, `["name"] = x`, `<name>x`, `name -> x`, and
    # `name: NAME` with `value: x` on the next line.
    rf"|{_NAMES}{_GAP}(?:value{_GAP})?+{_SEPARATOR}[ \t]{{0,40}}"
    # Digits before the separator can be the value, as in `name 1234: x`, also when
    # nothing follows the separator.
    rf"|{_NAMES}(?={_GAP}(?:value{_GAP})?+\d{_GAP_WITH_DIGITS}"
    rf"(?:value{_GAP_WITH_DIGITS})?+{_SEPARATOR})"
    # `<name type="y">x` and `<name value="x">`, but not the `<name:x` of a value that
    # ends in a name.
    rf"|</?(?:(?!{_NAMES}{_GAP_WITH_DIGITS}(?:value{_GAP_WITH_DIGITS})?+:)[\w:.-]){{0,40}}"
    rf"{_NAMES}\s"
    # `--name x` and `-name x`, also as two items of a list and after a written-out
    # line break or tab.
    rf"|(?:(?<!\w)|(?<=\\[nrt]))-(?!-)[\w.-]{{0,40}}{_NAMES}[\\\"',\s]{{1,9}}"
    r")(?=\s*\S)",
    re.IGNORECASE,
)
_FLAG = re.compile(rf"-[\w.-]{{0,40}}{_NAMES}[\\\"',\s]{{1,9}}(?=\s*\S)", re.IGNORECASE)
_NAME_END = re.compile(rf"(?:{_NAMES}|basic)[\\\"']{{0,9}}\Z", re.IGNORECASE)
_FLAG_DASH = re.compile(r"-[\w.]{0,40}\Z")
_LONG_WORD = re.compile(r"\S{16}")
_QUOTES = ("'", '"')


def _until_stable(change: Callable[[str], str], text: str) -> str:
    """Apply `change` until it changes nothing, because one can make another possible.

    Text that still changes in the last of `_MAX_ROUNDS` is replaced as a whole.
    """
    for _ in range(_MAX_ROUNDS):
        changed = change(text)
        if changed == text:
            return text
        text = changed
    return _REMOVED


def _mark_colour_codes(text: str) -> str:
    return _COLOUR_CODE.sub("\0", text)


def _plain(text: str) -> tuple[str, list[int]]:
    """Return `text` without colour codes and hidden characters, and where values start.

    Every other rule works on this form, so nothing that is dropped here can split a
    name, a token or a URL. A control character or a colour code can also be all that
    stands between a flag, `Bearer` or `Basic` and its value, or before a flag. The
    second result holds the places where such a value starts.
    """
    marked = _PLAIN_CONTROL.sub("\0", _INVISIBLE.sub("", text))
    pieces = _HIDDEN.split(_until_stable(_mark_colour_codes, marked))
    joined = "".join(pieces)
    length = len(joined.rstrip())
    values: list[int] = []
    for end in accumulate(len(piece) for piece in pieces[:-1]):
        if end >= length:
            break
        flag = _FLAG.match(joined, end)
        if flag:
            values.append(flag.end())
        # Without these two limits, the searches would take quadratic time.
        name = _NAME_END.search(joined, max(0, end - 60), end)
        if name and (
            _FLAG_DASH.search(joined, max(0, name.start() - 41), name.start())
            or (
                name[0].lower().startswith(("bearer", "basic"))
                and (
                    _LONG_WORD.match(joined, end)
                    or joined[max(0, name.start() - 1) : name.start()] in _QUOTES
                )
            )
        ):
            values.append(end)
    # The end of a flag can lie after the next place.
    return joined, sorted(values)


def _has_userinfo(url: re.Match[str]) -> bool:
    rest = url["rest"]
    # An image digest after a path is not userinfo.
    if "@" in rest.split("/", 1)[0] or "@" in rest.replace("@sha256:", ""):
        return True
    # A word can hold more than one URL, as compact JSON does.
    return _LOGIN_WITHOUT_AT.search(url[0]) is not None


def _start_of(url: re.Match[str]) -> int:
    """Return where the scheme starts in a word such as `url=https://h`."""
    return url.start() + len(url["scheme"].rstrip(_SCHEME_CHARS))


def _first_value(
    match: re.Match[str] | None, values: list[int], start: int
) -> tuple[int, int] | None:
    """Return where the first announcement after `start` starts, and where it ends.

    `match` is the first one of `_ANNOUNCED` after `start`. For a place in `values`,
    both are the start of the value.
    """
    index = bisect_left(values, start)
    value = values[index] if index < len(values) else None
    if match and (value is None or match.end() <= value):
        return match.span()
    return None if value is None else (value, value)


def _tokens(text: str) -> list[tuple[int, int]]:
    """Return where each token starts and ends, and overlapping ones as one.

    All patterns look at the same text: a random key can hold the start of another
    format, and removing that first can leave too little of the key to recognise.
    """
    patterns = (*_TOKENS, *_SECRET_VALUE_PATTERNS)
    tokens: list[tuple[int, int]] = []
    for start, end in sorted(
        token.span() for pattern in patterns for token in pattern.finditer(text)
    ):
        if tokens and start < tokens[-1][1]:
            tokens[-1] = (tokens[-1][0], max(tokens[-1][1], end))
        else:
            tokens.append((start, end))
    return tokens


def _outside(tokens: list[tuple[int, int]], place: int) -> int:
    """Return `place`, or where the token around it starts.

    What a cut leaves of a token can be too short to be recognised.
    """
    index = bisect_left(tokens, (place, 0)) - 1
    if index >= 0 and place < tokens[index][1]:
        return tokens[index][0]
    return place


def _remove_named(text: str, values: list[int]) -> str:
    """Remove everything after the first name that announces a credential.

    `values` are places where a value starts, as `_plain` found them. This runs before
    the rules for URLs and tokens, because they could take a part of the name or its
    separator. A name in a plain `user:password@` does not count: the `@` ends the
    value, and the whole URL goes later.
    """
    match = _ANNOUNCED.search(text)
    found = _first_value(match, values, 0)
    tokens = _tokens(text)
    for url in _WORD_WITH_URL.finditer(text):
        if found is None or found[0] < url.start("rest"):
            break
        user = _PLAIN_USERINFO.match(text, *url.span("rest"))
        if user and found[0] < user.end():
            # Searching again for each URL would take quadratic time.
            if match and match.start() < user.end():
                match = _ANNOUNCED.search(text, user.end())
            found = _first_value(match, values, user.end())
        if found and found[0] < url.end() and _has_userinfo(url):
            # The `@` that shows a password in this URL can stand after the name.
            return text[: _outside(tokens, _start_of(url))] + _REMOVED
    if found is None:
        return text
    start, end = found
    cut = _outside(tokens, end)
    if cut < end:
        return text[:cut] + _REMOVED
    return text[:end] + _REMOVED if start < end else f"{text[:end].rstrip()} {_REMOVED}"


def _count_unescaped(text: str, quote: str) -> int:
    """Count occurrences of ``quote`` not preceded by an odd number of backslashes."""
    unescaped = 0
    slashes = 0
    for char in text:
        if char == "\\":
            slashes += 1
            continue
        if char == quote and slashes % 2 == 0:
            unescaped += 1
        slashes = 0
    return unescaped


def _tail_opens_quote(tail: str, quote: str, prefix_open: bool) -> bool:
    """Tell whether ``quote`` in ``tail`` opens or continues a quoted value.

    A backslash-escaped quote in ``tail`` (odd number of preceding backslashes) is part
    of the query value rather than a closing delimiter. Otherwise ``tail`` opens a new
    quote when it holds more unescaped quotes than the single quote (if any) left open
    by the word's prefix before ``start``.
    """
    unescaped = 0
    slashes = 0
    for char in tail:
        if char == "\\":
            slashes += 1
            continue
        if char == quote:
            if slashes % 2 == 1:
                return True
            unescaped += 1
        slashes = 0
    return unescaped > int(prefix_open)


def _has_opening_quote(text: str, start: int, body: str, tail: str) -> bool:
    """Tell whether a scrubbed word segment opens a quote that can cross whitespace."""
    if any(quote in body for quote in _QUOTES):
        return True
    if not any(quote in tail for quote in _QUOTES):
        return False
    if not body or body.endswith("="):
        return True
    word_start = start
    while word_start > 0 and not text[word_start - 1].isspace():
        word_start -= 1
    prefix = text[word_start:start]
    return any(
        quote in tail
        and _tail_opens_quote(tail, quote, _count_unescaped(prefix, quote) % 2 == 1)
        for quote in _QUOTES
    )


def _remove_parts(text: str, parts: Iterable[tuple[int, int, int]]) -> str:
    """Remove parts of words, each given as start, place where names count, and end."""
    kept: list[str] = []
    position = 0
    for start, names, end in parts:
        kept += (text[position:start], _REMOVED)
        body = text[start:end].rstrip(_CLOSERS)
        # The `]` of an earlier `[removed]` belongs to the part.
        if body.endswith(_REMOVED[:-1]):
            body += _REMOVED[-1]
        position = start + len(body)
        tail = text[position:end]
        if _has_opening_quote(text, start, body, tail) or _NAME.search(
            text, names, position
        ):
            # A quoted or named value in this word can go on after the next blank.
            return "".join(kept)
    return "".join((*kept, text[position:]))


def _urls(text: str) -> Iterator[tuple[int, int, int]]:
    tokens = _tokens(text)
    for url in _WORD_WITH_URL.finditer(text):
        rest = url["rest"]
        if _has_userinfo(url):
            user = _PLAIN_USERINFO.match(text, *url.span("rest"))
            start = _outside(tokens, _start_of(url))
            yield start, user.end() if user else url.start("rest"), url.end()
        elif "?" in rest:
            start = url.start("rest") + rest.index("?") + 1
            yield start, start, url.end()


def _queries(text: str) -> Iterator[tuple[int, int, int]]:
    for word in _WORD_WITH_QUERY.finditer(text):
        start = word.start() + word[0].index("?") + 1
        yield start, start, word.end()


def _remove_tokens(text: str) -> str:
    kept: list[str] = []
    position = 0
    for start, end in _tokens(text):
        kept += (text[position:start], _REMOVED)
        position = end
    return "".join((*kept, text[position:]))


def _remove_keys(text: str) -> str:
    begin = _KEY_BEGIN.search(text)
    if begin is not None:
        text = text[: begin.start()] + _REMOVED
    # Without its header, nothing shows where the key begins or what else it is part of.
    return _REMOVED if _KEY_END.search(text) else text


def _scrub_all(text: str) -> str:
    text, values = _plain(text)
    text = _remove_keys(text)
    # A value can have gone with a key, and none starts inside the marker.
    end = len(text.removesuffix(_REMOVED))
    text = _remove_named(text, [value for value in values if value <= end])
    text = _remove_parts(text, _urls(text))
    text = _remove_parts(text, _queries(text))
    return _remove_tokens(text)


def _scrub_and_cut(text: str) -> str:
    return _until_stable(_scrub_all, text)[:MAX_MESSAGE_CHARS]


def scrub_message(text: str) -> str:
    """Return `text` without the credentials it recognises, cut to 500 characters.

    Pass the whole text and never cut it first: a token that a cut has shortened
    may no longer be recognised. The time grows with the length: a million
    characters can take seconds, and a text made to be slow more than ten times as
    long. Do not pass a long text in workflow code, and replace one of many megabytes
    as a whole.

    Control characters and most colour codes, zero-width and bidirectional characters
    are dropped; tabs and newlines stay. The other rules go by fixed prefixes, names
    and separators and by the shape of a URL, and do not guess where a value ends.
    Capitals matter for tokens, not for names. Each of these becomes `[removed]`:

    - a private key, from its header to the end of the text, or the whole text when it
      holds the end line of a key without the header before it;
    - a URL with a slash after its scheme and a user name or password before an `@`,
      and most URLs with a `user:password` whose `@` was cut out, so
      `docker://alpine:latest` goes too;
    - the rest of the word after the `?` of any other URL with a slash after its
      scheme, or of any word with a `=`, also encoded, after its `?`, so `/x?page=2`
      becomes `/x?[removed]`. Closing signs at its end stay: quotes, brackets,
      backticks, backslashes and `,;:.`;
    - all the text after such a URL or query when the removed part holds a `'` or `"`,
      not only at its end, or one of the names below. For a name, the scheme and the
      plain `user:password@` of the first URL in a word do not count. In that part,
      `basic` counts as a name, and so does a part of a longer word, as in
      `/x?max_tokens=5`;
    - a token and the ASCII letters, digits and `._~+/=:-` glued to its end, other
      than a plain `:` at the very end. A `+`, `/`, `:` or `=` may be escaped or
      percent-encoded. Tokens start with `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`,
      `github_pat_`, `xoxb-` and its variants, `xapp-`, `AKIA`, `ASIA`, `AIza`,
      `ya29.`, `GOCSPX-`, `AGE-SECRET-KEY-`, `tskey-`, `hskey-`, `tk_`, `eyJ` (JWTs)
      or `sk-` (not the one in `task-`, unless a letter, digit or `_` is before it),
      or match a pattern that `scan_secret_values` knows;
    - everything after `password`, `passwd`, `pwd`, `passphrase`, `secret`, `token`,
      `credential`, `signature`, `authorization`, `cookie`, `bearer`, `input_value`,
      `passwords`, `secrets`, `credentials`, `cookies`, a name that ends in `_pass` or
      `-pass`, or `key` or `keys` with `api`, `access`, `private`, `secret`,
      `account`, `auth`, `master`, `encryption`, `signing` or `subscription` before it
      and at most two signs or blanks between, other than `:`, `=` and `>`, when one
      of these is true:
      `:`, `=` or `>` follows the name, also after digits, signs, blanks or one `value`;
      name and value are two strings in `'` or `"` with a comma between them;
      it is a tag such as `<password type="x">`;
      it is a flag such as `--password x` or `-password x`.
      A number of up to four digits belongs to the name in `password_2` or `password[0]`.
      A name in the plain `user:password@` of the first URL in a word does not count;
    - everything after a quoted `auth` or `input` (Docker and Pydantic use them)
      when a `:` or `=` follows its closing quote, with only blanks between them;
    - everything after `Bearer` or `Basic` and a blank when a word of 16 characters
      or more follows, or when a quote is directly before the name.

    Put what matters to a reader before such a name, or on its own: the text after it
    is lost, harmless or not, as in `Unexpected token: '}' in line 3`, and so is a log
    line after it that starts with a time such as `2026-12-27 18:00:01` (without a `T`).

    This is a second line of defence, for text that is shown or logged. It is no
    reason to store text from outside the platform unencrypted. It cannot protect
    against a step that encodes a secret on purpose. The rules above are all it knows,
    so it misses at least some forms of these, and others:

    - a name that is not listed, such as the plural `tokens`, or that has no separator, as
      in the SQL `PASSWORD 'x'`, a row of a table or `API key provided: x`;
    - a short flag such as `-p x`, a flag in backticks or brackets, a pair in backticks
      or curly quotes, and a flag or tag with a long prefix before the name;
    - `Basic`, `auth` or `input` in another place than above, as in `{"Basic": "x"}` or
      `config["auth"] = "x"`, and a short value after `Bearer` or `Basic`;
    - a value that stands before its name, that has another field, an HTML element or
      other words between it and its name, as in `password is: x`, that has only signs
      or escapes and stands before the separator, or that has no name, as in the failing
      row of a database error;
    - a login URL whose `@` was cut out, above all when the password looks like a port;
    - a login URL without a slash after its scheme, as in `jdbc:oracle:thin:u/p@//h`, or
      with a host named `sha256`, because that looks like an image digest;
    - a secret in the path or fragment of a URL, `user:password@host` without a
      scheme, and a URL password that holds a space;
    - text with HTML entities, percent-encoding or escapes, above all when it is encoded
      twice;
    - a token in a format that is not listed, or shorter than its format;
    - a name or a token that an invisible character or a terminal code splits, when that
      one is not dropped or was cut short;
    - a key body without its header or end line, a key file in another format, an
      encoded key, and the later lines of base64 text that is broken over lines.

    It also removes harmless text that looks the same, such as all of
    `https://registry.example/@types/node`, a `git+https://` address with an `@`,
    and a long word with `sk-` in it, such as `sk-learn-pipeline-runner`. Text that
    still changes in the last of several rounds, as only nested codes do, goes whole.
    """
    # The cut can complete a match too.
    return _until_stable(_scrub_and_cut, text)


# Event types

_Positive = Annotated[Count, Field(ge=1)]
_RequestMac = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,64}:[0-9a-f]{64}$")
]
_DefinitionId = Annotated[
    str, StringConstraints(pattern=rf"^[a-z]{{1,8}}-{CUID2_BODY_PATTERN}$")
]


class RunEventType(StrEnum):
    """What happened to a run or to one of its steps."""

    run_started = "run.started"
    run_refused = "run.refused"
    run_succeeded = "run.succeeded"
    run_failed = "run.failed"
    run_cancelled = "run.cancelled"
    run_paused = "run.paused"
    run_resumed = "run.resumed"
    run_pause_expired = "run.pause_expired"
    run_pause_cancelled = "run.pause_cancelled"
    run_killed = "run.killed"
    step_started = "step.started"
    step_succeeded = "step.succeeded"
    step_failed = "step.failed"
    step_skipped = "step.skipped"
    turn_finished = "turn.finished"


class RunErrorCode(StrEnum):
    """Why a run was refused or ended, or why a step failed."""

    no_executor = "no_executor"
    not_bound = "not_bound"
    definition_changed = "definition_changed"
    invalid_reference = "invalid_reference"
    cycle = "cycle"
    too_large = "too_large"
    too_deep = "too_deep"
    project_archived = "project_archived"
    step_failed = "step_failed"
    executor_error = "executor_error"
    timed_out = "timed_out"
    outcome_unknown = "outcome_unknown"
    output_too_large = "output_too_large"
    turn_limit = "turn_limit"
    fork_source_gone = "fork_source_gone"
    interrupted = "interrupted"
    history_lost = "history_lost"
    terminated = "terminated"
    engine_error = "engine_error"
    killed = "killed"


MAX_ERROR_ITEMS: Final = 20
"""The most definitions, and the most steps, that one error names."""

_Item = TypeVar("_Item")

# The pattern of `Slug` without its anchors.
_SLUG = "[a-z0-9][a-z0-9-]{0,62}"
_NODE_PATH_PATTERN = f"^{_SLUG}(?:/{_SLUG}){{0,4}}$"
_NODE_PATH_RE = re.compile(_NODE_PATH_PATTERN)
NodePath = Annotated[str, StringConstraints(pattern=_NODE_PATH_PATTERN)]
_TYPE_NAME = r"^[A-Za-z_][A-Za-z0-9_]{0,127}$"

RUN_OBJECT_KEY_MAX_LEN: Final = 512
_RUN_OBJECT_KEY_RE = re.compile(rf"^runs/(run-{CUID2_BODY_PATTERN})/([a-z0-9/_.-]+)$")


def is_node_path(value: str) -> bool:
    """Return whether `value` is a valid step path (1 to 5 slash-separated slugs)."""
    return isinstance(value, str) and _NODE_PATH_RE.fullmatch(value) is not None


def is_run_object_key(value: str, run_id: str | None = None) -> bool:
    """Return whether `value` is a valid object storage key for a run.

    Keys have the form `runs/<run_id>/<name>` with no traversal segments. When
    `run_id` is given, the key must belong to that run.
    """
    if not isinstance(value, str) or len(value) > RUN_OBJECT_KEY_MAX_LEN:
        return False
    if ".." in value:
        return False
    match = _RUN_OBJECT_KEY_RE.fullmatch(value)
    if match is None:
        return False
    key_run_id, name = match.group(1), match.group(2)
    if run_id is not None and key_run_id != run_id:
        return False
    return not any(segment in {"", "."} for segment in name.split("/"))


def _require_run_object(ref: ObjectRef) -> ObjectRef:
    if not is_run_object_key(ref.key):
        raise ValueError("the key is not a valid run object key")
    return ref


# The schema states the patterns, which the validators of `ObjectRef` do not export.
_RunObjectRef = Annotated[
    _Ref,
    AfterValidator(_require_run_object),
    WithJsonSchema(
        {
            "type": "object",
            "properties": {
                "key": {
                    "type": "string",
                    "pattern": _RUN_OBJECT_KEY_RE.pattern,
                    "maxLength": RUN_OBJECT_KEY_MAX_LEN,
                },
                "mac": {
                    "type": "string",
                    "pattern": f"^{_OBJECT_MAC.pattern}$",
                },
                "size": {"type": "integer", "minimum": 0, "maximum": MAX_COUNT},
            },
            "required": ["key", "mac", "size"],
            "additionalProperties": False,
        }
    ),
]

RunReferenceField = Literal["task_id", "parent_run_id"]


# `model_construct` and `model_copy(update=...)` skip validation. With "always", a
# payload validates its parts again when it is built, so a bad part is refused there.
# Nothing here checks a payload that was itself made that way.
_REVALIDATED = ConfigDict(frozen=True, revalidate_instances="always")


class RunErrorDefinition(GuardedModel):
    """A definition that an error is about."""

    model_config = _REVALIDATED

    kind: KindName
    slug: Slug


def _first(items: tuple[_Item, ...]) -> tuple[_Item, ...]:
    return items[:MAX_ERROR_ITEMS]


def _require_plain_name(name: str) -> str:
    if scrub_message(name) != name:
        raise ValueError("the type name looks like a credential")
    return name


class RunError(GuardedModel):
    """What went wrong, as a code and typed facts, with no field for free text.

    `definitions` are the definitions that the error is about and `nodes` the paths of
    the steps involved, such as the steps of a loop. Of each, the first 20 are kept.
    A path has at most 5 levels.
    `exit_code` is how a command ended, negative for a signal, and `exception` is the
    name of an exception type.
    """

    model_config = _REVALIDATED

    code: RunErrorCode
    definitions: Annotated[
        tuple[RunErrorDefinition, ...],
        AfterValidator(_first),
        Field(json_schema_extra={"maxItems": MAX_ERROR_ITEMS}),
    ] = ()
    nodes: Annotated[
        tuple[NodePath, ...],
        AfterValidator(_first),
        Field(json_schema_extra={"maxItems": MAX_ERROR_ITEMS}),
    ] = ()
    exit_code: Annotated[int, Field(strict=True, ge=-(2**31), lt=2**32)] | None = None
    exception: (
        Annotated[
            str,
            StringConstraints(pattern=_TYPE_NAME),
            AfterValidator(_require_plain_name),
        ]
        | None
    ) = None

    @classmethod
    def from_exception(cls, code: RunErrorCode, error: BaseException) -> Self:
        """Return an error that names the type of `error` and nothing else of it.

        A name that is not a plain identifier of at most 128 characters, or that looks
        like a credential, is left out.

        The text of an exception can hold a credential in a form that no pattern
        knows. Store it encrypted, outside the event.
        """
        name = type(error).__name__
        plain = re.fullmatch(_TYPE_NAME, name) and scrub_message(name) == name
        return cls(code=code, exception=name if plain else None)


class RunDefinitionRef(GuardedModel):
    """A stored definition that a run resolved before it started.

    The record still names it after the run's details are deleted.
    """

    model_config = _REVALIDATED

    kind: KindName
    slug: Slug
    id: _DefinitionId
    version: DefinitionVersion

    @model_validator(mode="after")
    def _id_matches_kind(self) -> Self:
        prefix = FIRST_PARTY_PREFIXES[self.kind.removesuffix("s")]
        if not self.id.startswith(f"{prefix}-"):
            raise ValueError("the id does not belong to this kind")
        return self


# Payloads


def _refuse_killed(error: RunError) -> RunError:
    if error.code == RunErrorCode.killed:
        raise ValueError("the code killed belongs to run.killed")
    return error


_UnkilledError = Annotated[RunError, AfterValidator(_refuse_killed)]


class _EventPayload(GuardedModel):
    model_config = ConfigDict(frozen=True)


class _FirstPayload(_EventPayload):
    """A payload that can belong to the first event of a run.

    Event 1, whatever its type, carries `request_mac`, unless the run was closed from
    outside before it recorded anything.

    A payload does not know its position, so the writer sets it on the first event
    only. The event can be `run.started`, `run.refused`, `run.cancelled` or
    `run.failed`, because a run can end before it starts.
    """

    request_mac: _RequestMac | None = None


class RunStartedPayload(_FirstPayload):
    """The definitions the run resolved."""

    definitions: Annotated[
        tuple[RunDefinitionRef, ...], Field(max_length=MAX_RUN_DEFINITIONS)
    ]


class RunRefusedPayload(_FirstPayload):
    """The run could not start.

    `fields` names which of `task_id` and `parent_run_id` could not be resolved, each
    once, and is set exactly when the code is `invalid_reference`.
    """

    error: _UnkilledError
    fields: Annotated[
        tuple[RunReferenceField, ...],
        Field(json_schema_extra={"uniqueItems": True}),
    ] = ()

    @model_validator(mode="after")
    def _fields_match_code(self) -> Self:
        if bool(self.fields) != (self.error.code == RunErrorCode.invalid_reference):
            raise ValueError(
                "fields are set exactly when the code is invalid_reference"
            )
        if len(set(self.fields)) != len(self.fields):
            raise ValueError("fields names a field twice")
        return self


class RunSucceededPayload(_EventPayload):
    """The run finished. A step can have failed when an edge handled the failure."""


class RunFailedPayload(_FirstPayload):
    """The run ended with an error."""

    error: _UnkilledError


class RunCancelledPayload(_FirstPayload):
    """The run was cancelled."""


class _PausePayload(_EventPayload):
    """An event about one pause. The text of its prompt and answer is never in it."""

    pause_id: PauseId
    kind: PauseKind


class RunPausedPayload(_PausePayload):
    """The run waits for an answer. `prompt_ref` is the encrypted prompt."""

    prompt_ref: _RunObjectRef | None = None


class RunResumedPayload(_PausePayload):
    """The pause was answered, and the run goes on from there.

    `verdict` is what the answer decided and `answer_ref` the encrypted answer. After a
    verdict such as `abort_run` the run can still end with `run.failed`. The size and
    the `mac` of a stored object can tell equal or short answers apart, so the writer
    pads the object and puts the pause's id into it (ADR 019).
    """

    verdict: PauseAnswerVerdict
    answer_ref: _RunObjectRef | None = None

    @model_validator(mode="after")
    def _verdict_matches_kind(self) -> Self:
        if self.verdict not in PAUSE_KIND_VERDICTS[self.kind]:
            raise ValueError("the verdict does not belong to this kind of pause")
        return self


class RunPauseExpiredPayload(_PausePayload):
    """Nobody answered the pause in time."""


class RunPauseCancelledPayload(_PausePayload):
    """The pause ended without an answer, because the run was cancelled."""


class RunKilledPayload(_EventPayload):
    """An operator ended the run at once, without waiting for its steps.

    The code is always `killed`. `error.nodes` are the steps that were running, at most
    the first 20. Their outside actions may or may not have happened.
    """

    error: RunError

    @model_validator(mode="after")
    def _code_is_killed(self) -> Self:
        if self.error.code != RunErrorCode.killed:
            raise ValueError("the code must be killed")
        return self


class StepStartedPayload(_EventPayload):
    """A step began."""


class StepSucceededPayload(_EventPayload):
    """A step finished. `attempts` counts every try."""

    attempts: Count
    output_bytes: Count


class StepFailedPayload(_EventPayload):
    """A step ended with an error. `attempts` can be 0."""

    attempts: Count
    output_bytes: Count
    error: _UnkilledError


class StepSkippedPayload(_EventPayload):
    """No edge into the step was taken, so it did not run."""


class TurnFinishedPayload(_EventPayload):
    """One turn of an agent step ended, after `tool_calls` tool calls."""

    turn: _Positive
    tool_calls: Count


RUN_EVENT_PAYLOADS: Mapping[RunEventType, type[_EventPayload]] = MappingProxyType(
    {
        RunEventType.run_started: RunStartedPayload,
        RunEventType.run_refused: RunRefusedPayload,
        RunEventType.run_succeeded: RunSucceededPayload,
        RunEventType.run_failed: RunFailedPayload,
        RunEventType.run_cancelled: RunCancelledPayload,
        RunEventType.run_paused: RunPausedPayload,
        RunEventType.run_resumed: RunResumedPayload,
        RunEventType.run_pause_expired: RunPauseExpiredPayload,
        RunEventType.run_pause_cancelled: RunPauseCancelledPayload,
        RunEventType.run_killed: RunKilledPayload,
        RunEventType.step_started: StepStartedPayload,
        RunEventType.step_succeeded: StepSucceededPayload,
        RunEventType.step_failed: StepFailedPayload,
        RunEventType.step_skipped: StepSkippedPayload,
        RunEventType.turn_finished: TurnFinishedPayload,
    }
)
"""The payload model of each event type."""


def extract_event_payload_dict(payload: object) -> dict[str, Any]:
    """Return a plain dict copy of ``payload``, capturing ``model_construct`` fields.

    Raises ``ValueError`` when ``payload`` is neither a Pydantic model nor a mapping.
    """
    if isinstance(payload, BaseModel):
        raw: dict[str, Any] = payload.model_dump(mode="python", warnings=False)
        extras: tuple[Mapping[str, Any], ...] = (
            (payload.__dict__, payload.model_extra)
            if payload.model_extra
            else (payload.__dict__,)
        )
        for source in extras:
            for key, value in source.items():
                if key not in raw:
                    raw[key] = value
        return raw
    if isinstance(payload, Mapping):
        return dict(payload)
    raise ValueError("event payload must be a mapping or payload model")


def validate_event_payload(
    event_type: RunEventType, payload: _EventPayload | Mapping[str, Any]
) -> _EventPayload:
    """Validate `payload` against the model for `event_type`.

    A Pydantic model instance is dumped first so an instance built with
    `model_construct` or `model_copy(update=...)` cannot bypass validation.
    """
    model_cls = RUN_EVENT_PAYLOADS[event_type]
    return model_cls.model_validate(extract_event_payload_dict(payload))


class RunEventRecord(GuardedModel):
    """One event to append to a run's ordered event stream.

    The payload is always validated against `RUN_EVENT_PAYLOADS[event_type]` from
    its dumped form, so a payload built with `model_construct` is refused.
    """

    model_config = _REVALIDATED

    seq: _Positive
    event_type: RunEventType
    node_key: NodePath | None = None
    payload: SerializeAsAny[_EventPayload]
    payload_object_key: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _validate_event_payload(cls, data: Any) -> Any:
        if not isinstance(data, Mapping):
            return data
        raw_type = data.get("event_type")
        if raw_type is None:
            return data
        try:
            event_type = RunEventType(raw_type)
        except ValueError:
            return data
        raw_payload = data.get("payload")
        if raw_payload is None:
            return data
        validated = validate_event_payload(event_type, raw_payload)
        updated = dict(data)
        updated["event_type"] = event_type
        updated["payload"] = validated
        return updated

    @model_validator(mode="after")
    def _check_object_key(self) -> Self:
        if self.payload_object_key is not None and not is_run_object_key(
            self.payload_object_key
        ):
            raise ValueError("payload_object_key is not a valid run object key")
        return self
