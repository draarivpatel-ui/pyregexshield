import re
import time
import unittest

from pyregexshield import UnsafeRegexError, analyze_regex, safe_compile
from pyregexshield.analyzer import charclass_charset
from pyregexshield.parser import parse_regex


class NestedBranchAlternationTests(unittest.TestCase):
    def test_ambiguous_choice_inside_a_branch_is_found(self):
        for pattern in (
            r"^(?:b|(?:a|aa))*x$", r"^(?:((?:ab|a)|b))+x$", r"^(?:(?:[^a]|[^a])|ab)+c", r"^(?:,|((a|aa)))+$",
            r"^(?:1|(?:b|(?:ab|a)|,)+?(\d){2,})x$", r"^(?:b|(?:a|aa)){1,40}x$", r"^(?:b|(?:c|(?:d|(?:a|aa))))*x$",
        ):
            result = analyze_regex(pattern)
            self.assertFalse(result.safe, pattern)
            self.assertIn("REDOS_OVERLAPPING_ALTERNATION", [item.code for item in result.findings], pattern)
            with self.assertRaises(UnsafeRegexError):
                safe_compile(pattern)

    def test_lookarounds_and_anchors_do_not_hide_a_nested_choice(self):
        for pattern in (r"^(?:b|(?:a|aa)(?=.)|c)*x$", r"^(?:b|(?:a|aa)\B|c)*x$"):
            self.assertFalse(analyze_regex(pattern).safe, pattern)

    def test_unambiguous_nested_alternation_is_still_accepted(self):
        for pattern in (r"^(?:b|(?:a|c))*x$", r"^(?:a(?:b|c)|d(?:e|f))*$", r"^(?:x|(?:ab|cd))+$", r"^(?:\d|(?:[a-z]|[A-Z]))+$", r"^(?:a|(?:b(?:c|d)|e))*$"):
            self.assertTrue(analyze_regex(pattern).safe, pattern)

    def test_analysis_time_is_bounded(self):
        inner = "|".join("%c%c" % (97 + i // 26, 97 + i % 26) for i in range(600))
        started = time.monotonic()
        for pattern in ("(?:1|(?:" + inner + "))*", "(?:1|(?:a|c))*" * 250, "(?:b|" * 60 + "a" + ")" * 60 + "*"):
            analyze_regex(pattern)
        self.assertLess(time.monotonic() - started, 15.0)

    def test_long_character_classes_stay_near_linear(self):
        members = "".join(chr(0x4E00 + 2 * i) for i in range(4000))
        started = time.monotonic()
        for pattern in ("[" + members + "]", "(?i)[" + members + "]", r"(?i)" + r"[\w-]+," * 580):
            analyze_regex(pattern)
        self.assertLess(time.monotonic() - started, 4.0)

    def test_character_class_members_are_unchanged(self):
        for body in (r"a-cx\d", r"^a-cx\d", r"\W_", "k", "^k", r"\s\S"):
            for flags in (0, re.I, re.A, re.I | re.A):
                node = parse_regex("[" + body + "]", flags)
                found = charclass_charset(node)
                compiled = re.compile("[" + body + "]", flags)
                for value in list(range(0x250)) + [0x0660, 0x1E9E, 0x212A]:
                    self.assertEqual(found.contains(chr(value)), bool(compiled.match(chr(value))), (body, flags, value))

    def test_optional_or_alternative_repetition_is_still_adjacent(self):
        for pattern in (r"^(?:a+)?a+$", r"^(?:a+|c)a+$", r"^a+(?:c|(a+))?$", r"^(?:a+|c)(?:a+|d)(?:a+|e)$", r"^(?:[^b]+|c)?(?:a|b){2,}$"):
            result = analyze_regex(pattern)
            self.assertFalse(result.safe, pattern)
            self.assertIn("REDOS_OVERLAPPING_ADJACENT_QUANTIFIERS", [item.code for item in result.findings], pattern)
        for pattern in (r"^(?:a+)?b+$", r"^(?:\d+|x)[a-z]+$", r"^-?\d+(?:\.\d+)?$", r"^(?:\d+-)?\d+$", r"^(?:[a-z]+:)?\w+$", r"^a+(?:a?|b)$"):
            self.assertTrue(analyze_regex(pattern).safe, pattern)


if __name__ == "__main__":
    unittest.main()
