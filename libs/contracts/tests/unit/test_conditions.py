"""The condition language accepts a small part of CEL and refuses the rest."""

import pickle
import sys
import time
from typing import Any

import pytest

from contracts.conditions import (
    MAX_COMPARISONS,
    MAX_LENGTH,
    MAX_NESTING,
    ConditionError,
    StepStatus,
    applies,
    evaluate,
    parse,
)


def _holds(text: str, output: dict[str, Any], status: StepStatus = "succeeded") -> bool:
    return evaluate(parse(text), status=status, output=output)


def _refusal(text: str) -> ConditionError:
    with pytest.raises(ConditionError) as caught:
        parse(text)
    return caught.value


# What a condition may say


@pytest.mark.parametrize(
    ("operator", "below", "equal", "above"),
    [
        ("==", False, True, False),
        ("!=", True, False, True),
        ("<", True, False, False),
        ("<=", True, True, False),
        (">", False, False, True),
        (">=", False, True, True),
    ],
)
def test_every_operator_compares_numbers_and_text(
    operator: str, below: bool, equal: bool, above: bool
) -> None:
    for value, expected in ((1, below), (2, equal), (3, above)):
        assert _holds(f"output.n {operator} 2", {"n": value}) is expected
        assert _holds(f"output.n {operator} 2.0", {"n": value}) is expected
        assert _holds(f"output.n {operator} 2", {"n": float(value)}) is expected
    for text, expected in (("a", below), ("b", equal), ("c", above)):
        assert _holds(f"output.s {operator} 'b'", {"s": text}) is expected


def test_text_is_compared_character_by_character_with_case() -> None:
    assert _holds("output.s < '9'", {"s": "10"})
    assert not _holds("output.s == 'approve'", {"s": "Approve"})


def test_status_is_compared_with_its_two_values() -> None:
    pairs: list[tuple[StepStatus, StepStatus]] = [
        ("succeeded", "failed"),
        ("failed", "succeeded"),
    ]
    for status, other in pairs:
        assert _holds(f"status == '{status}'", {}, status)
        assert not _holds(f"status == '{status}'", {}, other)
        assert not _holds(f"status != '{status}'", {}, status)
        assert _holds(f"status != '{status}'", {}, other)


@pytest.mark.parametrize(
    ("literal", "value"),
    [
        ("'a'", "a"),
        ('"a"', "a"),
        ("''", ""),
        ('""', ""),
        ("'say \"hi\"'", 'say "hi"'),
        ('"it\'s"', "it's"),
        ("'a && b || !(c)'", "a && b || !(c)"),
        ("'é \U0001f600'", "é \U0001f600"),
        ("0", 0),
        ("-0", 0),
        ("-7", -7),
        ("9223372036854775807", 2**63 - 1),
        ("-9223372036854775808", -(2**63)),
        ("2.50", 2.5),
        ("-0.25", -0.25),
        ("true", True),
        ("false", False),
        ("null", None),
    ],
)
def test_every_kind_of_literal_equals_its_value(literal: str, value: object) -> None:
    assert _holds(f"output.x == {literal}", {"x": value})
    assert not _holds(f"output.x == {literal}", {"x": "something else"})


@pytest.mark.parametrize(
    ("text", "output"),
    [
        ("output.a.b.c == 1", {"a": {"b": {"c": 1}}}),
        ('output["run-tests"].ok == true', {"run-tests": {"ok": True}}),
        ("output['run-tests']['a b'].ok == true", {"run-tests": {"a b": {"ok": True}}}),
        ('output[""] == 1', {"": 1}),
        ('output["in"] == 1', {"in": 1}),
        ("output._a1 == 1", {"_a1": 1}),
        ("output.status == 1", {"status": 1}),
        ("output.if == 1", {"if": 1}),
        ("\t output . a\r\n==\n1 \n", {"a": 1}),
        ("output.a==1&&!output.b||output.c", {"a": 1, "b": False, "c": False}),
    ],
)
def test_names_and_white_space(text: str, output: dict[str, Any]) -> None:
    assert _holds(text, output)
    assert not _holds(text, {"c": False, "b": True})


@pytest.mark.parametrize("a", [False, True])
@pytest.mark.parametrize("b", [False, True])
@pytest.mark.parametrize("c", [False, True])
def test_not_binds_before_and_which_binds_before_or(a: bool, b: bool, c: bool) -> None:
    output = {"a": a, "b": b, "c": c}
    for text, expected in {
        "output.a || output.b && output.c": a or (b and c),
        "output.a && output.b || output.c": (a and b) or c,
        "(output.a || output.b) && output.c": (a or b) and c,
        "output.a && (output.b || output.c)": a and (b or c),
        "!output.a && output.b": (not a) and b,
        "!(output.a && output.b)": not (a and b),
        "!output.a || output.b": (not a) or b,
        "!!output.a": a,
        "!!!output.a": not a,
        "!!(output.a || !output.b)": a or not b,
        "output.a || output.b || output.c": a or b or c,
        "output.a && output.b && output.c": a and b and c,
    }.items():
        assert _holds(text, output) is expected, text


@pytest.mark.parametrize("value", [False, True])
def test_not_binds_before_a_comparison(value: bool) -> None:
    for text, expected in {
        "!output.a == true": not value,
        "!output.a == false": value,
        "!output.a != true": value,
        "!output.a != false": not value,
        "!!output.a == true": value,
        "!!output.a == false": not value,
        "!output.a == true && output.b": not value,
        "!(output.a == true)": not value,
    }.items():
        assert _holds(text, {"a": value, "b": True}) is expected, text


def test_not_before_a_comparison_needs_a_boolean_field() -> None:
    outputs: list[dict[str, Any]] = [{}, {"a": None}, {"a": "x"}, {"a": 0}]
    for text in ("!output.a == true", "!!output.a != true"):
        for output in outputs:
            with pytest.raises(ConditionError, match="does not hold a boolean"):
                _holds(text, output)
    assert _holds("!(output.a == true)", {})


# Missing fields and types


@pytest.mark.parametrize(
    "output",
    [{}, {"a": None}, {"a": {}}, {"a": []}, {"a": "b"}, {"a": 1}, {"a": {"b": None}}],
)
def test_a_missing_field_equals_null_and_nothing_else(output: dict[str, Any]) -> None:
    assert _holds("output.a.b == null", output)
    assert not _holds("output.a.b != null", output)
    for literal in ("''", "0", "false", "'null'"):
        assert not _holds(f"output.a.b == {literal}", output)
        assert _holds(f"output.a.b != {literal}", output)


def test_values_of_different_types_are_never_equal() -> None:
    values: dict[str, Any] = {"1": 1, "'1'": "1", "true": True, "null": None}
    for literal in values:
        for other, value in values.items():
            assert _holds(f"output.x == {literal}", {"x": value}) is (other == literal)
            assert _holds(f"output.x != {literal}", {"x": value}) is (other != literal)
    containers: list[Any] = [[], {}, [1], {"a": 1}]
    for value in containers:
        for literal in values:
            assert not _holds(f"output.x == {literal}", {"x": value})
            assert _holds(f"output.x != {literal}", {"x": value})
    assert not _holds("output.x == 0", {"x": False})
    assert not _holds("output.x == 1.0", {"x": True})


@pytest.mark.parametrize("operator", ["<", "<=", ">", ">="])
@pytest.mark.parametrize(
    ("literal", "value"),
    [
        ("5", "5"),
        ("5", True),
        ("5", None),
        ("5", []),
        ("'5'", 5),
        ("'5'", None),
        ("'5'", {}),
    ],
)
def test_ordering_values_of_different_types_is_an_error(
    operator: str, literal: str, value: Any
) -> None:
    condition = parse(f"output.a || output.x {operator} {literal}")
    with pytest.raises(ConditionError) as caught:
        evaluate(condition, status="succeeded", output={"a": False, "x": value})
    assert caught.value.position == 13
    assert "at character 13" in str(caught.value)


@pytest.mark.parametrize("value", ["SENTINEL", 1, 0, None, [], {}])
def test_an_operand_on_its_own_must_hold_a_boolean(value: object) -> None:
    for text in ("output.x", "!output.x"):
        with pytest.raises(ConditionError) as caught:
            _holds(text, {"x": value})
        assert "SENTINEL" not in str(caught.value)


@pytest.mark.parametrize(
    ("text", "position"),
    [
        ("output.no || output.x", 14),
        ("output.no || !output.x == true", 15),
        ("output.no || output.x < 1", 14),
    ],
)
def test_an_error_while_evaluating_points_at_the_field(
    text: str, position: int
) -> None:
    with pytest.raises(ConditionError) as caught:
        _holds(text, {"no": False})
    assert caught.value.position == position


def test_an_error_counts_only_when_the_other_side_does_not_decide() -> None:
    output = {"yes": True, "no": False}
    error = "output.missing < 3"
    for text, expected in {
        f"{error} || output.yes": True,
        f"output.yes || {error}": True,
        f"{error} && output.no": False,
        f"output.no && {error}": False,
    }.items():
        assert _holds(text, output) is expected, text
    for text in (
        f"{error} || output.no",
        f"output.no || {error}",
        f"{error} && output.yes",
        f"output.yes && {error}",
        f"!({error})",
    ):
        with pytest.raises(ConditionError):
            _holds(text, output)


def test_the_first_of_two_errors_is_reported() -> None:
    for joint in ("||", "&&"):
        with pytest.raises(ConditionError) as caught:
            _holds(f"output.x < 1 {joint} output.y < 1", {})
        assert caught.value.position == 1


def test_a_deep_or_large_output_is_not_walked() -> None:
    deep: Any = {}
    for _ in range(sys.getrecursionlimit() * 3):
        deep = {"a": deep}
    assert not _holds("output.x == 'a'", {"x": deep})
    assert _holds("output.x != null", {"x": deep})
    path = ".a" * 2000
    assert _holds(f"output{path} != null", deep)


# When an edge applies


@pytest.mark.parametrize(
    ("text", "succeeded", "failed"),
    [
        (None, True, False),
        ("status == 'succeeded'", True, False),
        ("status == 'failed'", False, True),
        ("(status == 'failed')", False, True),
        ("output.x == 'y' || status == 'failed'", False, True),
        ("status == 'failed' || status == 'succeeded'", True, True),
        ("!(status == 'succeeded')", False, True),
        ("status != 'failed' || output.x == 'y'", True, False),
        ("status == 'failed' || output.x != 'y'", True, True),
        ("output.x != 'y'", True, False),
        ("output.x == null", True, False),
        ("output.status != 'y'", True, False),
        ("output.x != 'status'", True, False),
        ("output['status'] != 'y'", True, False),
        ("output.x == 'y'", False, False),
    ],
)
def test_only_a_condition_that_names_status_applies_to_a_failed_step(
    text: str | None, succeeded: bool, failed: bool
) -> None:
    assert applies(text, "succeeded", {}) is succeeded
    assert applies(text, "failed", {}) is failed


def test_an_empty_condition_is_an_error_and_not_a_missing_one() -> None:
    for status in ("succeeded", "failed"):
        with pytest.raises(ConditionError):
            applies("", status, {})


def test_a_condition_without_status_is_not_evaluated_for_a_failed_step() -> None:
    assert applies("output.x < 3", "failed", {}) is False
    with pytest.raises(ConditionError):
        applies("output.x < 3", "succeeded", {})


# What is refused


@pytest.mark.parametrize(
    ("text", "position"),
    [
        ("", 1),
        (" \n", 3),
        ("ok", 1),
        ("ok == 'yes'", 1),
        ("SENTINEL", 1),
        ("true", 1),
        ("'a' == output.a", 1),
        ("1 == 1", 1),
        ("output", 7),
        ("output == 1", 8),
        ("output.", 8),
        ("output..a", 8),
        ("output.a.", 10),
        ("output.1", 8),
        ("output.'a'", 8),
        ("output.é", 8),
        ("output.aé == 1", 9),
        ("output.a\u0661 == 1", 9),
        ("output.a ||\routput.b", 12),
        ("output.a\f", 9),
        ("output.a\v", 9),
        ("output.a\u200b", 9),
        ("output\xa0.a", 7),
        ("\ufeffoutput.a", 1),
        ("Output.a", 1),
        ("status", 1),
        ("!status", 2),
        ("(status)", 2),
        ("status && output.a", 1),
        ("status || output.a", 1),
        ("status.a == 1", 7),
        ("status == 'success'", 11),
        ("status == 'Failed'", 11),
        ("status == 'fail'", 11),
        ("status == 1", 11),
        ("status == null", 11),
        ("status < 'failed'", 8),
        # Names that CEL keeps for itself.
        ("output.in == 1", 8),
        ("output.true == 1", 8),
        ("output.false", 8),
        ("output.a.null", 10),
        # Functions, arithmetic, lists and indexes.
        ("os.system('x')", 1),
        ("has(output.a)", 1),
        ("output.a.size() == 1", 14),
        ("output.a.startsWith('x')", 20),
        ("size(output.a) == 1", 1),
        ("output.a + 1 == 2", 10),
        ("output.a - 1 == 2", 10),
        ("output.run-tests.ok", 11),
        ("output.a -1 == 2", 10),
        ("output.a == 1 + 1", 15),
        ("output.a == -output.b", 13),
        ("output.a == - 1", 13),
        ("output.a % 2 == 0", 10),
        ("output.a in ['x']", 10),
        ("'x' in output.a", 1),
        ("output.a == ['x']", 13),
        ("output.a == {}", 13),
        ("output[0] == 1", 8),
        ("output[-1] == 1", 8),
        ("output[output.a] == 1", 8),
        ("output['a' + 'b'] == 1", 12),
        ("output['a'", 11),
        ("output[]", 8),
        ("output[a]", 8),
        ("output.a ? output.b : output.c", 10),
        # Other comparisons.
        ("output.a == output.b", 13),
        ("output.a == status", 13),
        ("output.a == b", 13),
        ("output.a == True", 13),
        ("output.a ==", 12),
        ("output.a = 1", 10),
        ("output.a === 1", 12),
        ("output.a <> 1", 11),
        ("output.a == 1 == 2", 15),
        ("output.a == 1 != true", 15),
        ("(output.a) == true", 12),
        ("output.a < null", 10),
        ("output.a >= true", 10),
        ("output.a <= false", 10),
        ("output.a > true", 10),
        # `!` negates only the left side, which then never holds such a value.
        ("!output.a == null", 1),
        ("!output.a != 1", 1),
        ("!!output.a != 'x'", 1),
        ("!output.a < 3", 1),
        ("!status == 'failed'", 1),
        # Numbers.
        ("output.a == 007", 13),
        ("output.a == 01.5", 13),
        ("output.a == -01", 13),
        ("output.a == 1.", 14),
        ("output.a == .5", 13),
        ("output.a == +5", 13),
        ("output.a == 1e5", 14),
        ("output.a == 1.5e5", 16),
        ("output.a == 0x1f", 14),
        ("output.a == 5u", 14),
        ("output.a == 1_000", 14),
        ("output.a == \u0661", 13),
        ("output.a == 9223372036854775808", 13),
        ("output.a == -9223372036854775809", 13),
        ("output.a == " + "9" * 4000, 13),
        ("output.a == " + "9" * 400 + ".0", 13),
        # Text.
        ("output.a == 'x", 13),
        ("output.a == 'x\"", 13),
        ("output.a == \u2018x\u2019", 13),
        ("output.a == `x`", 13),
        ("output.a == '''x'''", 15),
        ("output.a == r'x'", 13),
        ("output.a == b'x'", 13),
        # Joining and closing.
        ("output.a output.b", 10),
        ("output.a & output.b", 10),
        ("output.a | output.b", 10),
        ("output.a and output.b", 10),
        ("output.a && ", 13),
        ("&& output.a", 1),
        ("output.a && && output.b", 13),
        ("output.a ||| output.b", 12),
        ("not output.a", 1),
        ("!", 2),
        ("()", 2),
        ("(output.a", 10),
        ("output.a)", 9),
        ("(output.a))", 11),
        ("output.a;", 9),
        ("output.a // why", 10),
        ("output.a # why", 10),
        ("output.a == 'x' SENTINEL", 17),
    ],
)
def test_everything_else_is_refused_at_its_position(text: str, position: int) -> None:
    error = _refusal(text)
    assert error.position == position
    assert f"at character {position}:" in str(error)


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize(
    "code",
    [
        0x00,
        0x09,
        0x0A,
        0x0D,
        0x1B,
        0x5C,
        0x85,
        0xA0,
        0xAD,
        0x200B,
        0x200E,
        0x2028,
        0x202E,
        0x2066,
        0x2800,
        0x3164,
        0x13441,
        0x1D159,
        0xD800,
        0xDFFF,
        0xFEFF,
        0xFFFC,
    ],
)
def test_text_and_names_refuse_some_characters(quote: str, code: int) -> None:
    text = f"{quote}x{chr(code)}n{quote}"
    assert _refusal(f"output.a == {text}").position == 13
    assert _refusal(f"output[{text}] == 1").position == 8


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("ok", "expected status, output, ! or an opening parenthesis"),
        ("output", "output needs the name of a field"),
        (
            "output.2xx == 1",
            "expected a letter or _; write other names in brackets and quotes",
        ),
        ("output.in", "write this name in brackets and quotes"),
        ("output[1]", "expected a name in quotes"),
        ("output['a'", "expected a closing bracket"),
        (
            "output['a\\n']",
            "text needs a closing quote on the same line and no backslash",
        ),
        ("output.a b", "expected &&, || or the end of the condition"),
        ("(output.a", "expected &&, || or a closing parenthesis"),
        ("status", "status needs a comparison"),
        ("status < 'failed'", "status can only be compared with == or !="),
        ("status == 'ok'", "status is 'succeeded' or 'failed'"),
        ("output.a < null", "only numbers and text have an order"),
        (
            "output.a == b",
            "expected text in quotes, a number, true, false or null",
        ),
        (
            "output.a == 'b",
            "text needs a closing quote on the same line and no backslash",
        ),
        (
            "output.a == 'b\u200b'",
            "text holds a tab or an invisible or unsupported character",
        ),
        (
            "output['b\u202e']",
            "text holds a tab or an invisible or unsupported character",
        ),
        ("output.a == 01", "a number has no leading zero"),
        ("output.a == 9223372036854775808", "the number is too large"),
        (
            "!output.a == 'b'",
            "put parentheses around the comparison that ! negates",
        ),
    ],
)
def test_a_refusal_says_what_to_change(text: str, reason: str) -> None:
    assert _refusal(text).reason == reason


@pytest.mark.parametrize(
    "text",
    [
        "SENTINEL",
        "SENTINEL(output.a)",
        "output.SENTINEL ==",
        "output.a == SENTINEL",
        "output.a == 'SENTINEL",
        "output.a == 'SENTINEL' 1",
        "output['SENTINEL'",
        "output.a.SENTINEL()",
        "status == 'SENTINEL'",
        "output.a SENTINEL",
        "output.a == 'x' && 'SENTINEL'",
        "!output.a == 'SENTINEL'",
        "output.a == 'x' " + "SENTINEL" * 1000,
    ],
)
def test_a_refusal_never_repeats_the_condition(text: str) -> None:
    error = _refusal(text)
    seen: BaseException | None = error
    while seen is not None:
        assert "SENTINEL" not in f"{seen} {seen!r} {seen.args}"
        seen = seen.__cause__ or seen.__context__


def test_an_error_while_evaluating_repeats_neither_the_condition_nor_a_value() -> None:
    for text, value in (
        ("output.SENTINEL < 'SENTINEL'", 5),
        ("output.SENTINEL", 5),
        ("output.SENTINEL", "SENTINEL"),
    ):
        with pytest.raises(ConditionError) as caught:
            _holds(text, {"SENTINEL": value})
        assert "SENTINEL" not in f"{caught.value} {caught.value!r}"


def test_an_error_survives_pickling() -> None:
    error = _refusal("output.a ==")
    copy = pickle.loads(pickle.dumps(error))
    assert (str(copy), copy.position) == (str(error), error.position)


# Limits


def test_the_length_limit_counts_characters() -> None:
    frame = len("output.a == ''")
    text = f"output.a == '{'é' * (MAX_LENGTH - frame)}'"
    assert len(text) == MAX_LENGTH == 4096
    assert parse(text)
    error = _refusal(f"{text} ")
    assert error.position == MAX_LENGTH + 1
    assert "at most 4096 characters" in str(error)


@pytest.mark.parametrize("operand", ["output.a", "output.a == 1", "status != 'failed'"])
@pytest.mark.parametrize("joint", [" && ", " || "])
def test_the_limit_on_comparisons(operand: str, joint: str) -> None:
    assert MAX_COMPARISONS == 64
    assert parse(joint.join([operand] * 64))
    error = _refusal(joint.join([operand] * 65))
    assert error.position == 64 * len(operand + joint) + 1
    assert "at most 64 comparisons" in str(error)


def test_the_limit_on_comparisons_counts_the_whole_condition() -> None:
    half = " && ".join(["output.a"] * 32)
    assert parse(f"({half}) || ({half})")
    with pytest.raises(ConditionError, match="at most 64 comparisons"):
        parse(f"({half}) || ({half}) || output.a")


def test_the_limit_on_nested_parentheses() -> None:
    assert MAX_NESTING == 16
    assert _holds("(" * 16 + "output.a" + ")" * 16, {"a": True})
    assert _holds("!(" * 16 + "output.a" + ")" * 16, {"a": True})
    error = _refusal("(" * 17 + "output.a" + ")" * 17)
    assert error.position == 17
    assert "at most 16 levels" in str(error)
    # Only open parentheses count, not all of them.
    groups = " && ".join(["((output.a))"] * 60)
    assert parse(f"{groups} && {'(' * 16}output.a{')' * 16}")
    with pytest.raises(ConditionError, match="at most 16 levels"):
        parse(f"{groups} && {'(' * 17}output.a{')' * 17}")


@pytest.mark.parametrize(
    "text",
    [
        "(" * MAX_LENGTH,
        "!" * MAX_LENGTH,
        "!(" * (MAX_LENGTH // 2),
        "[" * MAX_LENGTH,
        "output" + "['a" * 1300,
        "output.a == " + "'" * (MAX_LENGTH - 12),
        " " * MAX_LENGTH,
        "output.a" + "&&" * 2000,
    ],
)
def test_hostile_text_is_refused_quickly(text: str) -> None:
    started = time.perf_counter()
    _refusal(text)
    assert time.perf_counter() - started < 1


def test_a_long_number_is_refused_when_python_would_not_convert_it() -> None:
    limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    try:
        assert _refusal("output.a == " + "9" * 700).position == 13
    finally:
        sys.set_int_max_str_digits(limit)


def test_the_longest_chain_of_not_and_the_longest_path_are_accepted() -> None:
    count = MAX_LENGTH - len("output.a")
    assert _holds("!" * count + "output.a", {"a": True}) is (count % 2 == 0)
    path = "output" + ".a" * ((MAX_LENGTH - len("output == null")) // 2)
    assert _holds(f"{path} == null", {})
