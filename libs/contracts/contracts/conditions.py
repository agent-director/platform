"""The condition on a workflow edge: a small part of CEL, parsed and evaluated.

A condition compares the status of a finished step, or a field of its output,
with fixed values and joins the comparisons with ``&&``, ``||`` and ``!``::

    or         := and ("||" and)*
    and        := unary ("&&" unary)*
    unary      := "!"* ("(" or ")" | comparison)
    comparison := operand (("==" | "!=" | "<" | "<=" | ">" | ">=") literal)?
    operand    := "status" | "output" ("." name | "[" string "]")+
    literal    := string | integer | decimal | "true" | "false" | "null"

As in CEL, ``!`` negates the operand of a comparison and not the comparison, so
after it a field is compared only with ``true`` or ``false``. ``status`` is always
compared, with ``==`` or ``!=`` and one of its two values. The other operators take
only numbers and text.

Every condition is also valid CEL (https://cel.dev). It has no functions, no
arithmetic and no comparison of two fields.

Conditions are untrusted input. An error names the position and the rule. It
never repeats the condition or a value of the output.

This module imports only the standard library, ``contracts.text`` and pydantic's
``JsonValue``.
"""

import math
import operator
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, get_args

from pydantic import JsonValue

from contracts.text import is_visible

StepStatus = Literal["succeeded", "failed"]

MAX_LENGTH = 4096
MAX_COMPARISONS = 64
MAX_NESTING = 16

_STATUSES = get_args(StepStatus)
_QUOTES = ("'", '"')
_UNCLOSED = "text needs a closing quote on the same line and no backslash"
_MIN_INTEGER = -(2**63)
_MAX_INTEGER = 2**63 - 1

# A carriage return on its own is refused: a terminal would write the rest of the
# condition over its start.
_SPACE = re.compile(r"(?:[ \t\n]|\r\n)*")
_TOKEN = re.compile(
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<number>-?[0-9]+(?:\.[0-9]+)?)"
    r"|(?P<string>'[^'\\\r\n]*'"
    r'|"[^"\\\r\n]*")'
    r"|(?P<symbol>\|\||&&|[=!<>]=|[<>!().\[\]])"
)
_LEADING_ZERO = re.compile(r"-?0[0-9]")
_CONSTANTS: Mapping[str, bool | None] = {"true": True, "false": False, "null": None}
# CEL does not accept these after a dot.
_KEYWORDS = frozenset({*_CONSTANTS, "in"})

_ORDERINGS: Mapping[str, Callable[[Any, Any], bool]] = {
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
}
_OPERATORS = frozenset({"==", "!=", *_ORDERINGS})

_Scalar = str | int | float | bool | None


class ConditionError(ValueError):
    """A condition that cannot be parsed or evaluated.

    ``position`` counts the characters of the condition from 1.
    """

    def __init__(self, reason: str, position: int) -> None:
        super().__init__(reason, position)
        self.reason = reason
        self.position = position

    def __str__(self) -> str:  # pyrefly: ignore[missing-override-decorator]
        return f"the condition fails at character {self.position}: {self.reason}"


# The nodes compare by identity, because Python holds 1, 1.0 and True for equal
# and two different conditions would count as the same.


@dataclass(frozen=True, slots=True, eq=False)
class Comparison:
    """An operand, compared with a literal unless ``operator`` is None.

    ``path`` holds the names below ``output``, or None for ``status``.
    """

    path: tuple[str, ...] | None
    operator: str | None
    literal: _Scalar
    position: int


@dataclass(frozen=True, slots=True, eq=False)
class Not:
    """True when ``term`` is false."""

    term: "Term"


@dataclass(frozen=True, slots=True, eq=False)
class AllOf:
    """Terms joined by ``&&``."""

    terms: tuple["Term", ...]


@dataclass(frozen=True, slots=True, eq=False)
class AnyOf:
    """Terms joined by ``||``."""

    terms: tuple["Term", ...]


Term = Comparison | Not | AllOf | AnyOf


@dataclass(frozen=True, slots=True, eq=False)
class Condition:
    """A parsed condition. ``names_status`` tells whether it uses ``status``."""

    root: Term
    names_status: bool


class _Parser:
    """Reads one token ahead. ``position`` is where that token starts."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._end = 0
        self._comparisons = 0
        self._depth = 0
        self.names_status = False
        self._advance()

    def _advance(self) -> None:
        space = _SPACE.match(self._text, self._end)
        start = self._end if space is None else space.end()
        self.position = start + 1
        self._kind = "end"
        self._value = ""
        if start < len(self._text):
            token = _TOKEN.match(self._text, start)
            # An unknown character fails where it is read, with the reason that
            # fits that place.
            self._kind = "unknown" if token is None else str(token.lastgroup)
            self._value = self._text[start] if token is None else token[0]
            self._end = start + len(self._value)

    def _at(self, *symbols: str) -> bool:
        return self._kind == "symbol" and self._value in symbols

    def _take(self, symbol: str) -> bool:
        found = self._at(symbol)
        if found:
            self._advance()
        return found

    def _fail(self, reason: str) -> ConditionError:
        return ConditionError(reason, self.position)

    def parse(self) -> Term:
        term = self._any_of()
        if self._kind != "end":
            raise self._fail("expected &&, || or the end of the condition")
        return term

    def _any_of(self) -> Term:
        terms = [self._all_of()]
        while self._take("||"):
            terms.append(self._all_of())
        return terms[0] if len(terms) == 1 else AnyOf(tuple(terms))

    def _all_of(self) -> Term:
        terms = [self._unary()]
        while self._take("&&"):
            terms.append(self._unary())
        return terms[0] if len(terms) == 1 else AllOf(tuple(terms))

    def _unary(self) -> Term:
        start = self.position
        count = 0
        while self._take("!"):
            count += 1
        if self._at("("):
            term = self._group()
        else:
            term = self._comparison()
            if count and term.operator is not None:
                # As in CEL, ! negates the operand and not the comparison, so the
                # left side is a boolean. Such a comparison keeps or flips it.
                if not isinstance(term.literal, bool):
                    raise ConditionError(
                        "put parentheses around the comparison that ! negates", start
                    )
                if (term.operator == "==") != term.literal:
                    count += 1
                term = Comparison(term.path, None, None, term.position)
        return Not(term) if count % 2 else term

    def _group(self) -> Term:
        if self._depth == MAX_NESTING:
            raise self._fail(f"at most {MAX_NESTING} levels of parentheses")
        self._advance()
        self._depth += 1
        term = self._any_of()
        self._depth -= 1
        if not self._take(")"):
            raise self._fail("expected &&, || or a closing parenthesis")
        return term

    def _comparison(self) -> Comparison:
        start = self.position
        if self._kind != "name" or self._value not in ("status", "output"):
            raise self._fail("expected status, output, ! or an opening parenthesis")
        if self._comparisons == MAX_COMPARISONS:
            raise self._fail(f"at most {MAX_COMPARISONS} comparisons")
        self._comparisons += 1
        is_status = self._value == "status"
        self._advance()
        if is_status:
            self.names_status = True
            return self._status_comparison(start)
        path = self._path()
        if not self._at(*_OPERATORS):
            return Comparison(path, None, None, start)
        symbol, symbol_position = self._value, self.position
        self._advance()
        literal = self._literal()
        if symbol in _ORDERINGS and (literal is None or isinstance(literal, bool)):
            raise ConditionError("only numbers and text have an order", symbol_position)
        return Comparison(path, symbol, literal, start)

    def _status_comparison(self, start: int) -> Comparison:
        if self._kind == "end" or self._at(")", "&&", "||"):
            raise ConditionError("status needs a comparison", start)
        if not self._at("==", "!="):
            raise self._fail("status can only be compared with == or !=")
        symbol = self._value
        self._advance()
        position = self.position
        literal = self._literal()
        if literal not in _STATUSES:
            raise ConditionError("status is 'succeeded' or 'failed'", position)
        return Comparison(None, symbol, literal, start)

    def _path(self) -> tuple[str, ...]:
        path: list[str] = []
        while self._at(".", "["):
            if self._take("."):
                if self._kind != "name":
                    raise self._fail(
                        "expected a letter or _; write other names in brackets and quotes"
                    )
                if self._value in _KEYWORDS:
                    raise self._fail("write this name in brackets and quotes")
                path.append(self._value)
                self._advance()
            else:
                self._advance()
                if self._kind != "string":
                    raise self._fail(
                        _UNCLOSED
                        if self._value in _QUOTES
                        else "expected a name in quotes"
                    )
                path.append(self._quoted())
                self._advance()
                if not self._take("]"):
                    raise self._fail("expected a closing bracket")
        if not path:
            raise self._fail("output needs the name of a field")
        return tuple(path)

    def _literal(self) -> _Scalar:
        value: _Scalar
        if self._kind == "string":
            value = self._quoted()
        elif self._kind == "number":
            value = self._number()
        elif self._kind == "name" and self._value in _CONSTANTS:
            value = _CONSTANTS[self._value]
        elif self._value in _QUOTES:
            raise self._fail(_UNCLOSED)
        else:
            raise self._fail("expected text in quotes, a number, true, false or null")
        self._advance()
        return value

    def _quoted(self) -> str:
        value = self._value[1:-1]
        # A reviewer must see every character that decides a comparison.
        if not is_visible(value):
            raise self._fail(
                "text holds a tab or an invisible or unsupported character"
            )
        return value

    def _number(self) -> int | float:
        if _LEADING_ZERO.match(self._value):
            raise self._fail("a number has no leading zero")
        if "." in self._value:
            value = float(self._value)
            if math.isfinite(value):
                return value
        # 20 characters hold every 64-bit integer. The length is checked first,
        # because Python can be set to refuse the conversion of a longer one.
        elif len(self._value) <= 20:
            value = int(self._value)
            if _MIN_INTEGER <= value <= _MAX_INTEGER:
                return value
        raise self._fail("the number is too large")


def parse(text: str) -> Condition:
    """Parse a condition, or raise ``ConditionError``."""
    if len(text) > MAX_LENGTH:
        raise ConditionError(f"at most {MAX_LENGTH} characters", MAX_LENGTH + 1)
    parser = _Parser(text)
    root = parser.parse()
    return Condition(root, parser.names_status)


def _kind(value: object) -> str:
    """Name the JSON type of a value. A boolean is not a number."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    return "text" if isinstance(value, str) else "container"


def _lookup(path: tuple[str, ...], output: Mapping[str, JsonValue]) -> object:
    """Return the field at ``path``, or None when any part of it is missing."""
    value: object = output
    for name in path:
        if not isinstance(value, Mapping) or name not in value:
            return None
        value = value[name]
    return value


def _compare(
    node: Comparison, status: StepStatus, output: Mapping[str, JsonValue]
) -> bool:
    value = status if node.path is None else _lookup(node.path, output)
    if node.operator is None:
        if not isinstance(value, bool):
            raise ConditionError("the field does not hold a boolean", node.position)
        return value
    same_kind = _kind(value) == _kind(node.literal)
    order = _ORDERINGS.get(node.operator)
    if order is None:
        equal = same_kind and value == node.literal
        return equal if node.operator == "==" else not equal
    if not same_kind:
        raise ConditionError(
            "the field cannot be ordered against this value", node.position
        )
    return order(value, node.literal)


def _holds(term: Term, status: StepStatus, output: Mapping[str, JsonValue]) -> bool:
    if isinstance(term, Comparison):
        return _compare(term, status, output)
    if isinstance(term, Not):
        return not _holds(term.term, status, output)
    # One true term decides ||, and one false term decides &&, wherever it stands.
    decisive = isinstance(term, AnyOf)
    first_error: ConditionError | None = None
    for part in term.terms:
        try:
            if _holds(part, status, output) is decisive:
                return decisive
        except ConditionError as error:
            first_error = first_error or error
    if first_error is not None:
        raise first_error
    return not decisive


def evaluate(
    condition: Condition, *, status: StepStatus, output: Mapping[str, JsonValue]
) -> bool:
    """Tell whether a condition holds for a finished step.

    A field that is missing counts as ``null``. Values of different types are
    never equal, and a boolean is not a number. ``ConditionError`` is raised when
    a field is ordered against a value of another type, or stands alone without
    holding a boolean, unless another part of ``&&`` or ``||`` decides the result.
    """
    return _holds(condition.root, status, output)


def applies(
    text: str | None, status: StepStatus, output: Mapping[str, JsonValue]
) -> bool:
    """Tell whether an edge with this condition is followed after a step.

    Without a condition, or with one that never names ``status``, an edge is
    followed only after a step that succeeded.
    """
    if text is None:
        return status == "succeeded"
    condition = parse(text)
    if status != "succeeded" and not condition.names_status:
        return False
    return evaluate(condition, status=status, output=output)
