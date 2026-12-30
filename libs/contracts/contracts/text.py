"""Rules for text that people read and compare.

This module imports only the standard library.
"""

import re

# Characters that show nothing although `str.isprintable` accepts them: the
# default-ignorable code points of Unicode, characters whose name says that they
# are blank, such as U+2800 BRAILLE PATTERN BLANK, and U+FFFC OBJECT REPLACEMENT
# CHARACTER, which looks like a space in some fonts.
_BLANK = re.compile(
    r"[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180d\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\ufffc"
    r"\U00013441\U00013442\U00016fe4\U0001d159\U000e0100-\U000e01ef]"
)

# Zero-width and bidirectional characters and lone surrogates.
INVISIBLE = re.compile(
    r"[\xad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ud800-\udfff"
    r"\U000e0000-\U000e007f]+"
)


def is_visible(value: str) -> bool:
    """Tell whether every character of ``value`` shows something.

    A space counts as visible. A tab, a line break and a character that this
    Python's Unicode version does not know do not.
    """
    return value.isprintable() and _BLANK.search(value) is None


def has_visible_text(value: str) -> bool:
    """Tell whether ``value`` holds at least one visible non-whitespace character."""
    return any(is_visible(char) and not char.isspace() for char in value)
