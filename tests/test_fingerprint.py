import os
import re
import subprocess
import sys
import unittest
from dataclasses import fields, replace

from pyregexshield import RegexPolicy, analyze_regex


class AnalysisFingerprintTests(unittest.TestCase):
    def test_fresh_safe_and_unsafe_calls_are_stable(self):
        for pattern in ("abc", "(a+)+", "[", "\ud800"):
            with self.subTest(pattern=pattern):
                first = analyze_regex(pattern)
                self.assertRegex(first.fingerprint, "^[0-9a-f]{64}$")
                self.assertEqual(first.fingerprint, analyze_regex(pattern).fingerprint)
        self.assertTrue(analyze_regex("abc").safe)
        self.assertFalse(analyze_regex("(a+)+").safe)

    def test_pattern_code_points_and_whitespace_are_preserved(self):
        patterns = ("a", "a ", "é", "e\u0301")
        self.assertEqual(len({analyze_regex(p).fingerprint for p in patterns}), len(patterns))

    def test_flags_are_canonical_and_meaningful(self):
        self.assertEqual(analyze_regex("a").fingerprint,
                         analyze_regex("a", flags=re.UNICODE).fingerprint)
        self.assertEqual(analyze_regex("a", flags=re.I).fingerprint,
                         analyze_regex("a", flags=int(re.I)).fingerprint)
        self.assertNotEqual(analyze_regex("a").fingerprint,
                            analyze_regex("a", flags=re.I).fingerprint)
        self.assertEqual(analyze_regex("(?i)a").fingerprint,
                         analyze_regex("(?i)a", flags=re.I).fingerprint)

    def test_flag_inside_a_verbose_comment_is_not_applied(self):
        pattern = "# (?i)\na"
        self.assertNotEqual(analyze_regex(pattern, flags=re.VERBOSE).fingerprint,
                            analyze_regex(pattern, flags=re.VERBOSE | re.I).fingerprint)
        self.assertEqual(analyze_regex(pattern).fingerprint,
                         analyze_regex(pattern, flags=re.I).fingerprint)

    def test_every_policy_limit_and_blocking_setting_contributes(self):
        policy = RegexPolicy()
        original = analyze_regex("abc", policy=policy).fingerprint
        for field in fields(policy):
            value = getattr(policy, field.name)
            changed = value + 1 if isinstance(value, int) else "high"
            with self.subTest(field=field.name):
                self.assertNotEqual(original, analyze_regex("abc", policy=replace(
                    policy, **{field.name: changed})).fingerprint)

    def test_parser_limit_result_also_has_a_stable_fingerprint(self):
        result = analyze_regex("abcdef", policy=RegexPolicy(max_pattern_length=3))
        self.assertFalse(result.safe)
        self.assertEqual(result.fingerprint, analyze_regex(
            "abcdef", policy=RegexPolicy(max_pattern_length=3)).fingerprint)
        self.assertNotEqual(result.fingerprint, analyze_regex(
            "abcdef", policy=RegexPolicy(max_pattern_length=4)).fingerprint)

    def test_fresh_process_and_hash_seed_do_not_change_fingerprint(self):
        expected = analyze_regex("(a+)+").fingerprint
        code = "from pyregexshield import analyze_regex; print(analyze_regex('(a+)+').fingerprint)"
        for seed in ("1", "42"):
            actual = subprocess.check_output([sys.executable, "-c", code], text=True,
                env={**os.environ, "PYTHONHASHSEED": seed}).strip()
            self.assertEqual(actual, expected)
