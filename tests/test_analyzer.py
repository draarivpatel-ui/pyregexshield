from __future__ import annotations

import re
import time
import unittest
from dataclasses import FrozenInstanceError

from pyregexshield import RegexPolicy, analyze_regex
from pyregexshield.analyzer import AnalysisResult, Finding

from helpers import add_matrix_tests


_NESTED_QUANTIFIER_PATTERNS = (
    r"(a+)+", r"(a*)*", r"(a?)*", r"(a+)*", r"(a*)+", r"([a-z]+)*", r"(\w+)+", r"(.*)+", r"(.+)*",
    r"(a{1,5})+", r"(a{1,5}){2,}", r"(a+){2}", r"(a+){2,}", r"((a+))+", r"(?:a+)+", r"(?:[a-z]+)+",
    r"(?:\d+)+", r"(x+x+)+y", r"(x+)+y", r"((x+)x+)+y", r"([a-zA-Z]+)*", r"([0-9]+)*", r"(\s*)*",
    r"(a|b+)+", r"(a+|b)+", r"(a+|b+)+", r"((a|b)+)+", r"(?:a+(?:b+)?)+", r"(a+)+$", r"^(a+)+",
)

_OVERLAPPING_ALTERNATION_PATTERNS = (
    r"(a|a)+", r"(a|ab)+", r"(ab|a)+", r"(a|a*)+", r"(\w|\d)+", r"(\d|\w)+", r"([a-z]|[a-f])+",
    r"(.|\s)+", r"(foo|foobar)+", r"(bar|ba)+", r"(a{2}|aa)+", r"(x|xy)+", r"(xy|x)+",
    r"([0-9]|[0-8])+", r"([a-c]|[b-d])+", r"(\S|\w)+", r"(\W|\s)+",
    r"(?:a(?:a|))+$", r"(?:a(?:|a))+$", r"(?:a(?:aa|a))+$", r"(?:a(?:a|)a)+$",
    r"(?:[a-z](?:[a-z]|))+$", r"(a(a|))+$", r"(?:(?:a|)a)+$", r"(?:(?:|a)a)+$",
    r"(?:a(?:x|x),)+$", r"(?:a((b)|(b)),)+$", r"(?:a?b(?:a|))+$",
    r"(?:(?:a|)b(?:a|))+$", r"(?:(?:a|)(?:b|))+$", r"(?:z(?:xu|xv|xv))+$", r"(a|aa){16}",
    r"(?:a(?:a|)(?:(?:,{99999,100000}){100000}){100000})+",
    r"((?i)a|A)+", r"(?i)(a|A)+", r"(?i:(a|A)+)", r"(?i:a|A)+", r"(aa|aA)+", r"(\w|[a-z])+",
    r"([a-z]|\w)+", r"([^z]|[a-y])+", r"(.|\w)+", r"([\s\S]|\w)+", r"(a|aa|aaa)+",
)

_ADJACENT_QUANTIFIER_PATTERNS = (
    r".*.*", r".+.+", r".*.+", r".+.*", r"\s+\s+", r"\S+\S+", r"\w+\w+", r"\d+\d+",
    r"[a-z]+[a-z]+", r"[a-z]*[a-z]*", r"a+a+", r"a*a*", r"a+a*", r"a*a+", r"[ab]+[ab]+",
    r".*foo.*bar.*", r"^.*foo.*bar.*", r"\w+foo\w+bar\w+", r"[a-z]+x[a-z]+x[a-z]+",
    r"\d+\d*", r"\w+\w*", r"[a-z]{1,20}[a-z]{1,20}", r"a{1,20}a{1,20}", r"a*a+",
    r"[a-z]+\d*[a-z]+$", r"\w+\s*\w+$", r"a+b*a+", r"a+b*c*a+", r"\d+(?:px)*\d+$",
)

_BACKREFERENCE_PATTERNS = (
    r"(a)\1", r"(\w+)\1", r"(?P<x>\w+)(?P=x)", r"((a)+)\1", r"(a+)\1", r"(\d{2,4})\1",
    r"(?P<x>[a-z]+)x(?P=x)", r"((\w+))\2", r"(\w+)(\1)+", r"((a)\2+)",
)

_LOOKAROUND_PATTERNS = (
    r"(?=a)+", r"(?!a)*", r"(?<=a){2,}", r"(?<!a)+", r"(?=(?=a)a)", r"(?!(?!a)a)",
    r"(?<=(?=a)b)c", r"((?=a))+", r"(?:(?=a))+",
)

_BOUND_PATTERNS = (
    r"a{0,50000}", r"a{1001}", r"a{0,1001}", r"(a{101}){101}", r"(a{10,101}){10,101}",
    r"[a-z]{2000}", r"\w{0,5000}", r"a{0,1000000}",
)


def _expect_code(pattern, code):
    result = analyze_regex(pattern)
    codes = {finding.code for finding in result.findings}
    return result, codes, code


def _nested_runner(self, pattern):
    result, codes, code = _expect_code(pattern, "REDOS_STAR_HEIGHT_NESTED_QUANTIFIER")
    self.assertIn(code, codes, pattern)
    self.assertFalse(result.safe, pattern)
    self.assertIn(result.risk_level, ("high", "critical"), pattern)


def _overlap_runner(self, pattern):
    result, codes, code = _expect_code(pattern, "REDOS_OVERLAPPING_ALTERNATION")
    self.assertIn(code, codes, pattern)
    self.assertFalse(result.safe, pattern)


def _adjacent_runner(self, pattern):
    result, codes, code = _expect_code(pattern, "REDOS_OVERLAPPING_ADJACENT_QUANTIFIERS")
    self.assertIn(code, codes, pattern)
    self.assertFalse(result.safe, pattern)


def _backreference_runner(self, pattern):
    result, codes, code = _expect_code(pattern, "REDOS_BACKREFERENCE_QUANTIFIED")
    self.assertIn(code, codes, pattern)
    self.assertFalse(result.safe, pattern)


def _lookaround_runner(self, pattern):
    result, codes, code = _expect_code(pattern, "REDOS_COMPLEX_LOOKAROUND")
    self.assertIn(code, codes, pattern)
    self.assertFalse(result.safe, pattern)


def _bound_runner(self, pattern):
    result, codes, code = _expect_code(pattern, "REDOS_EXCESSIVE_REPETITION_BOUND")
    self.assertIn(code, codes, pattern)
    self.assertFalse(result.safe, pattern)


class NestedQuantifierMatrixTests(unittest.TestCase):
    pass


class OverlappingAlternationMatrixTests(unittest.TestCase):
    pass


class AdjacentQuantifierMatrixTests(unittest.TestCase):
    pass


class BackreferenceMatrixTests(unittest.TestCase):
    pass


class LookaroundMatrixTests(unittest.TestCase):
    pass


class BoundMatrixTests(unittest.TestCase):
    pass


add_matrix_tests(NestedQuantifierMatrixTests, _NESTED_QUANTIFIER_PATTERNS, "nested", _nested_runner)
add_matrix_tests(OverlappingAlternationMatrixTests, _OVERLAPPING_ALTERNATION_PATTERNS, "overlap", _overlap_runner)
add_matrix_tests(AdjacentQuantifierMatrixTests, _ADJACENT_QUANTIFIER_PATTERNS, "adjacent", _adjacent_runner)
add_matrix_tests(BackreferenceMatrixTests, _BACKREFERENCE_PATTERNS, "backref", _backreference_runner)
add_matrix_tests(LookaroundMatrixTests, _LOOKAROUND_PATTERNS, "lookaround", _lookaround_runner)
add_matrix_tests(BoundMatrixTests, _BOUND_PATTERNS, "bound", _bound_runner)


_SAFE_PATTERNS = (
    "", "a", "abc", "literal text", r"\.", r"\*", ".", "^$", r"\A\Z", r"\bword\b",
    "a*", "a+", "a?", "a*?", "a+?", "a??", "a{2}", "a{2,4}", "a{1,64}", "[a-z]", "[^a-z]", "[a-z0-9_-]",
    r"\d", r"\w", r"\s", r"\D", r"\W", r"\S", r"\d{4}", r"\w{1,32}", r"\s?\S+",
    r"^[a-z0-9_-]{1,64}$", r"^\d{4}-\d{2}-\d{2}$", r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    r"^[A-F0-9]{32}$", r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", r"^[a-z]+(?:\.[a-z]+)*$",
    r"^(?:foo|bar|baz)$", r"(foo|bar)+", r"(ab|cd)+", r"(a|b)+", r"(\d|[a-f])+",
    r"(?:[a-z]+,)+", r"(?:\d+,)+", r"(?:[a-z]+;)+", r"(?:,[a-z]+)+", r"(?:ab+c)+", r"(?:(?:a+),)+",
    r"(?:a(?:a|),)+", r"(?:[a-z](?:[a-z]|);)+", r"(?:a(?:a|)a,)+",
    r"(?:a(?:ab|))+$", r"(?:a(?:ba|))+$", r"(?:a?b(?:x|))+$",
    r"(a|a){2}", r"(a|aa){2}", r"(?:a(?:a|)){2}", r"(a|a)++", r"(?:a(?:a|))++",
    r"[a-z]+\d+[a-z]+", r"[a-z]+\d*#[a-z]+", r"[a-z]+#[a-z]+", r"[a-z]+[0-9]+", r"\s+\S+", r"\S+\s+", r"a{1,4}a{1,4}", r"[a-z]{1,4}[a-z]{1,4}",
    r".*\n.*", r"^.*\n.*", r"^[^,]+$", r"^[^@\s]+@[^@\s.]+\.[^@\s.]+$", r"^[A-Za-z0-9+/]{4}={0,2}$",
    r"^[+-]?\d+(\.\d+)?$", r"^(?:GET|POST|PUT|DELETE)\s+/[^\s]*\s+HTTP/1\.[01]$",
    r"^[A-Z][a-z]*$", r"^\w{1,32}:\w{1,32}$", r"^[0-7]{3,4}$", r"^x(?:[0-9a-f]{2})+$",
    r"(?=(?:fixed))abc", r"(?<=abc)def", r"(?<!abc)def", r"(?>a+)+", r"(a++)+", r"(?>a+)b",
    r"(?i:foo|bar)+", r"(?i)(foo|bar)+", r"(?i)^[a-z]{1,16}$", r"(?x) ^ [a-z]+ $",
    r"^$",
)


def _safe_runner(self, pattern):
    result = analyze_regex(pattern)
    blocking = [finding for finding in result.findings if finding.severity in ("medium", "high", "critical")]
    self.assertEqual(blocking, [], pattern)
    self.assertTrue(result.safe, pattern)


class SafePatternMatrixTests(unittest.TestCase):
    pass


add_matrix_tests(SafePatternMatrixTests, _SAFE_PATTERNS, "safe", _safe_runner)


_STRICT_CLEAN_PATTERNS = (
    r"^[a-z0-9_-]{1,64}$", r"^\d{4}-\d{2}-\d{2}$", r"^(?:foo|bar|baz)$",
    r"^[a-z]+(?:\.[a-z]+)*$", r"(?:[a-z]+,)+", r"[a-z]+#[a-z]+", r"\s+\S+",
    r"^[A-F0-9]{32}$", r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
)


def _strict_clean_runner(self, pattern):
    result = analyze_regex(pattern, policy=RegexPolicy().strict())
    self.assertEqual(result.findings, (), pattern)
    self.assertTrue(result.safe, pattern)


class StrictCleanMatrixTests(unittest.TestCase):
    pass


add_matrix_tests(StrictCleanMatrixTests, _STRICT_CLEAN_PATTERNS, "strict_clean", _strict_clean_runner)


def _conditional_backreference_chain(depth):
    parts = ["(a)"]
    for index in range(2, depth + 1):
        reference = index - 1
        parts.append("((?(%d)\\%d|\\%d))" % (reference, reference, reference))
    return "".join(parts)


class RoundTwoRegressionTests(unittest.TestCase):
    def test_chained_conditional_nullable_traversal_is_linear(self):
        from pyregexshield.analyzer import _Metrics
        from pyregexshield.parser import parse_regex

        original = _Metrics._nullable
        for depth in (4, 6, 8):
            calls = []

            def counting_metrics(self, node, visiting):
                calls.append(id(node))
                return original(self, node, visiting)

            _Metrics._nullable = counting_metrics
            try:
                root = parse_regex(_conditional_backreference_chain(depth))
                metrics = _Metrics(root)
                metrics.nullable(metrics.groups_by_index[depth].child)
            finally:
                _Metrics._nullable = original
            self.assertLessEqual(metrics._nullable_steps, metrics._nullable_step_budget)
            self.assertLessEqual(len(calls), depth * 20 + 30, (depth, len(calls)))

    def test_chained_conditional_analysis_respects_work_budget(self):
        depth = 18
        pattern = _conditional_backreference_chain(depth) + "(?:\\%d|z)+" % depth
        started = time.monotonic()
        result = analyze_regex(pattern)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.0, elapsed)
        self.assertIn("REDOS_BACKREFERENCE_QUANTIFIED", {finding.code for finding in result.findings})


class RoundThreeRegressionTests(unittest.TestCase):
    def test_repeated_concat_without_alternation_never_invokes_oracle(self):
        import pyregexshield.analyzer as analyzer

        pattern = r"(?:ab(?:c{32}){32})+"
        original = analyzer._compile_glu
        calls = [0]

        def counting_compile(node, metrics, counter):
            calls[0] += 1
            return original(node, metrics, counter)

        analyzer._compile_glu = counting_compile
        try:
            analyze_regex(pattern)
        finally:
            analyzer._compile_glu = original
        self.assertEqual(calls[0], 0, calls)

    def test_nested_bounded_repeats_share_one_compiler_budget(self):
        import pyregexshield.analyzer as analyzer

        pattern = r"(?:x(?:(?:(?:(?:)){32}){32}){32}(?:x|))+"
        original = analyzer._compile_glu
        calls = [0]

        def counting_compile(node, metrics, counter):
            calls[0] += 1
            return original(node, metrics, counter)

        analyzer._compile_glu = counting_compile
        try:
            analyze_regex(pattern)
        finally:
            analyzer._compile_glu = original
        self.assertLessEqual(calls[0], 4096, calls[0])

    def test_unsupported_nested_repeat_stops_compiler_immediately(self):
        import pyregexshield.analyzer as analyzer

        pattern = r"(?:(x)(?:(?:\1{32}){32}){32}(?:x|))+"
        original = analyzer._compile_glu
        calls = [0]

        def counting_compile(node, metrics, counter):
            calls[0] += 1
            return original(node, metrics, counter)

        analyzer._compile_glu = counting_compile
        try:
            analyze_regex(pattern)
        finally:
            analyzer._compile_glu = original
        self.assertLessEqual(calls[0], 512, calls[0])

    def test_large_flat_alternation_scan_does_not_materialize_all_pairs(self):
        from pyregexshield.charset import CharSet

        pattern = "(" + "|".join(chr(0x1000 + index) for index in range(2000)) + ")+"
        self.assertLessEqual(len(pattern), 4096)
        original = CharSet.overlaps
        calls = [0]

        def counting_overlaps(self, other):
            calls[0] += 1
            return original(self, other)

        CharSet.overlaps = counting_overlaps
        try:
            result = analyze_regex(pattern)
        finally:
            CharSet.overlaps = original
        self.assertTrue(result.safe)
        self.assertLessEqual(calls[0], 5000, calls[0])

    def test_intra_iteration_overlap_survives_nullable_arm_and_separator(self):
        for pattern in (r"(?:a(?:x|x|),)+", r"(?:a(?:x|x|)(?:,{33}))+"):
            result = analyze_regex(pattern)
            self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings}, pattern)

    def test_terminal_separator_suppresses_only_boundary_overlap(self):
        result = analyze_regex(r"(?:a(?:a|)(?:,{33}))+")
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})

    def test_distinct_empty_branch_choices_are_not_proven_unambiguous(self):
        from pyregexshield.analyzer import _Metrics, _glu_repeat_ambiguity
        from pyregexshield.nodes import RepeatNode, iter_nodes
        from pyregexshield.parser import parse_regex

        pattern = r"(?:a(?:(()|()))b,)+"
        root = parse_regex(pattern)
        metrics = _Metrics(root)
        repeat = next(node for node in iter_nodes(root) if isinstance(node, RepeatNode))
        self.assertIsNot(_glu_repeat_ambiguity(repeat, metrics), False)
        result = analyze_regex(pattern)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})

    def test_nested_unbounded_repeat_is_not_proven_unambiguous(self):
        from pyregexshield.analyzer import _Metrics, _glu_repeat_ambiguity
        from pyregexshield.nodes import RepeatNode, iter_nodes
        from pyregexshield.parser import parse_regex

        pattern = r"(?:a+(?:a|))+"
        root = parse_regex(pattern)
        metrics = _Metrics(root)
        repeat = next(node for node in iter_nodes(root) if isinstance(node, RepeatNode))
        self.assertIsNot(_glu_repeat_ambiguity(repeat, metrics), False)
        result = analyze_regex(pattern)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})

    def test_ordered_finite_repeat_does_not_invent_skipped_copy(self):
        result = analyze_regex(r"(?:z(a){2,4}(?:z|),)+")
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})

    def test_exact_branch_work_is_not_exempted_by_count_alone(self):
        unsafe = analyze_regex(r"(a|a|a|a){15}")
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in unsafe.findings})
        safe = analyze_regex(r"(a|a){2}")
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in safe.findings})


class RoundFourRegressionTests(unittest.TestCase):
    def test_cross_site_nullable_alternations_survive_copy_cap_separator(self):
        for pattern in (
            r"(?:a(?:x|y|)(?:x|y|)(?:,{33}))+",
            r"(?:a(?:a|b|)(?:a|b|)(?:,{33}))+",
        ):
            result = analyze_regex(pattern)
            self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings}, pattern)

        control = analyze_regex(r"(?:a(?:x|)(?:y|)(?:,{33}))+")
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in control.findings})

    def test_impossible_empty_choice_arm_cannot_force_oracle_true(self):
        from pyregexshield.analyzer import _Metrics, _glu_repeat_ambiguity
        from pyregexshield.nodes import RepeatNode, iter_nodes
        from pyregexshield.parser import parse_regex

        pattern = r"(?:a(?:a|)(?:(?:|)[^\x00-\U0010ffff]|b),)+"
        root = parse_regex(pattern)
        metrics = _Metrics(root)
        repeat = next(node for node in iter_nodes(root) if isinstance(node, RepeatNode))
        self.assertIs(_glu_repeat_ambiguity(repeat, metrics), False)
        result = analyze_regex(pattern)
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})

    def test_variable_repeat_count_choices_multiply_exact_count_work(self):
        from pyregexshield.analyzer import _iteration_branch_work
        from pyregexshield.nodes import RepeatNode, iter_nodes
        from pyregexshield.parser import parse_regex

        root = parse_regex(r"(?:a{1,4}a{1,4}){2}")
        outer = next(node for node in iter_nodes(root) if isinstance(node, RepeatNode) and node.max_count == 2)
        self.assertEqual(_iteration_branch_work(outer.child), 16)

        result = analyze_regex(r"(?:(b|b)za{1,4}a{1,4}z){4}")
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})


class RoundFiveRegressionTests(unittest.TestCase):
    def test_optional_suffix_cross_site_overlap_with_disjoint_first_sets(self):
        for pattern in (
            r"(?:z(?:a(?:b|)|)(?:b|))+",
            r"(?:z(?:a(?:b|)|)(?:b|)(?:,{33}))+",
            r"(?:(?:,{33})z(?:a(?:b|)|)(?:b|))+",
            r"(?:q(?:a(?:b|)|)(?:b|)(?:,{33}z))+",
        ):
            result = analyze_regex(pattern)
            self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings}, pattern)

    def test_internal_overlap_is_not_mislabeled_as_cross_site(self):
        result = analyze_regex(r"(?:z(?:x|x|)(?:y|)(?:,{33}))+")
        messages = [finding.message for finding in result.findings if finding.code == "REDOS_OVERLAPPING_ALTERNATION"]
        self.assertTrue(any("Branches 1 and 2" in message for message in messages), messages)
        self.assertFalse(any("Adjacent nullable sites" in message for message in messages), messages)

    def test_equal_width_distinct_optional_words_separator_is_unique(self):
        for pattern in (
            r"(?:(?:ab|)(?:ac|)(?:,{33}))+",
            r"(?:(?:,{33})(?:ab|)(?:ac|))+",
            r"(?:(?:ab|)(?:ac|)(?:,{33}z))+",
        ):
            result = analyze_regex(pattern)
            self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings}, pattern)

    def test_many_nullable_sites_use_one_bounded_body_scan(self):
        import pyregexshield.analyzer as analyzer

        nullable_sites = "".join(
            "(?:(?:" + chr(0x2000 + index) + "|)(?:)){1}"
            for index in range(180)
        )
        pattern = "(?:z(?:x|)" + nullable_sites + "(?:,{33}))+"
        self.assertLessEqual(len(pattern), 4096)
        original = analyzer._compile_glu
        calls = [0]

        def counting_compile(node, metrics, counter):
            calls[0] += 1
            return original(node, metrics, counter)

        analyzer._compile_glu = counting_compile
        started = time.monotonic()
        try:
            result = analyze_regex(pattern)
        finally:
            analyzer._compile_glu = original
        elapsed = time.monotonic() - started
        self.assertLessEqual(calls[0], 2048, calls[0])
        self.assertLess(elapsed, 2.0, elapsed)
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})


class RoundSixRegressionTests(unittest.TestCase):
    def test_exact_once_wrappers_do_not_hide_optional_suffix_cross_site_overlap(self):
        for pattern in (
            r"(?:z(?:a(?:b|)|){1}(?:b|){1,1})+",
            r"(?:z(?:a(?:b|)|){1,1}(?:b|){1})+",
            r"(?:z(?:(?:a(?:b|)|)(?:b|)){1})+",
            r"(?:z(?:(?:a(?:b|)|){1}(?:b|){1,1}){1})+",
        ):
            result = analyze_regex(pattern)
            self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings}, pattern)
            messages = [finding.message for finding in result.findings if finding.code == "REDOS_OVERLAPPING_ALTERNATION"]
            self.assertTrue(any("Adjacent nullable sites" in message for message in messages), (pattern, messages))

    def test_equal_width_long_exact_prefix_optional_words_are_unique(self):
        for pattern in (
            r"(?:(?:a{40}b|)(?:a{40}c|),{40})+",
            r"(?:(?:,{40})(?:a{40}b|)(?:a{40}c|))+",
            r"(?:(?:a{40}b|)(?:a{40}c|)(?:,{40}z))+",
        ):
            result = analyze_regex(pattern)
            self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings}, pattern)
            self.assertFalse(any(finding.severity == "critical" for finding in result.findings), pattern)

    def test_unknown_cross_site_scan_is_not_called_a_witness(self):
        result = analyze_regex(r"(?:(?:a{40}b|)(?:a{40}b|),{40})+")
        overlapping = [finding for finding in result.findings if finding.code == "REDOS_OVERLAPPING_ALTERNATION"]
        self.assertTrue(overlapping)
        self.assertFalse(any(finding.severity == "critical" for finding in overlapping), overlapping)
        self.assertFalse(any("Adjacent nullable sites" in finding.message for finding in overlapping), overlapping)
        self.assertTrue(any("could not be decided" in finding.message for finding in overlapping), overlapping)

    def test_unknown_compilation_terminal_separator_scan_is_linear(self):
        from pyregexshield.analyzer import _Metrics, _glu_repeat_ambiguity
        from pyregexshield.nodes import RepeatNode, iter_nodes
        from pyregexshield.parser import parse_regex

        site_count = 240
        nullable_sites = "".join("(?:a" + chr(0x2000 + index) + "|)" for index in range(site_count))
        pattern = "(?:a{40}" + nullable_sites + ",{40})+"
        self.assertLessEqual(len(pattern), 4096)
        root = parse_regex(pattern)
        metrics = _Metrics(root)
        repeat = next(node for node in iter_nodes(root) if isinstance(node, RepeatNode))
        self.assertIsNone(_glu_repeat_ambiguity(repeat, metrics))
        original = _Metrics.exact_width
        calls = [0]

        def counting_exact_width(self, node):
            calls[0] += 1
            return original(self, node)

        _Metrics.exact_width = counting_exact_width
        started = time.monotonic()
        try:
            result = analyze_regex(pattern)
        finally:
            _Metrics.exact_width = original
        elapsed = time.monotonic() - started
        self.assertLessEqual(calls[0], site_count * 8 + 100, calls[0])
        self.assertLess(elapsed, 1.0, elapsed)
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})


class RoundSevenRegressionTests(unittest.TestCase):
    def test_capped_nullable_runs_separated_by_mandatory_repeat_stay_unknown(self):
        result = analyze_regex(r"(?:z(?:a|)(?:b|)a{40}(?:a|)(?:b|),{40})+")
        overlapping = [finding for finding in result.findings if finding.code == "REDOS_OVERLAPPING_ALTERNATION"]
        self.assertTrue(overlapping)
        self.assertTrue(any("could not be decided" in finding.message for finding in overlapping), overlapping)

        separated = analyze_regex(r"(?:z(?:a|)(?:b|);{40}(?:a|)(?:b|),{40})+")
        overlapping = [finding for finding in separated.findings if finding.code == "REDOS_OVERLAPPING_ALTERNATION"]
        self.assertTrue(overlapping)
        self.assertTrue(any("could not be decided" in finding.message for finding in overlapping), overlapping)

    def test_optional_fixed_suffix_prefix_word_blurs_repeat_boundary(self):
        result = analyze_regex(r"(?:a{40}b(?:c{40}a{40}b|)c{40})+")
        overlapping = [finding for finding in result.findings if finding.code == "REDOS_OVERLAPPING_ALTERNATION"]
        self.assertTrue(overlapping)
        self.assertTrue(any("blur the next iteration boundary" in finding.message for finding in overlapping), overlapping)

    def test_rle_comparison_reads_final_distinguishing_offset(self):
        from pyregexshield.analyzer import _fixed_profiles_overlap
        from pyregexshield.charset import CharSet

        first = ((CharSet.from_char("a"), 41),)
        second = ((CharSet.from_char("a"), 40), (CharSet.from_char("b"), 1))
        self.assertFalse(_fixed_profiles_overlap(first, second))

        result = analyze_regex(r"(?:(?:a{41}|)(?:a{40}b|),{40})+")
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})
        self.assertTrue(result.safe)


class RoundEightRegressionTests(unittest.TestCase):
    def test_capped_multi_run_core_keeps_cross_site_evidence_unknown(self):
        result = analyze_regex(r"(?:z[bc]{1,2}(?:a|)b(?:a|)[bd]{1,2}a{40})+")
        overlapping = [finding for finding in result.findings if finding.code == "REDOS_OVERLAPPING_ALTERNATION"]
        self.assertTrue(overlapping)
        self.assertTrue(any("could not be decided" in finding.message for finding in overlapping), overlapping)

    def test_proven_within_body_ambiguity_survives_terminal_separator(self):
        result = analyze_regex(r"(?:a{1,2}(?:a|)(?:b|),)+")
        overlapping = [finding for finding in result.findings if finding.code == "REDOS_OVERLAPPING_ALTERNATION"]
        self.assertTrue(overlapping)


class RoundNineRegressionTests(unittest.TestCase):
    def test_single_optional_site_can_trade_with_mandatory_repeat_before_separator(self):
        result = analyze_regex(r"((?:a{1,2}){1}(?:a|),)+")
        self.assertFalse(result.safe)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})

    def test_ambiguous_terminal_exact_count_alternation_is_not_a_separator_proof(self):
        result = analyze_regex(r"(?:b(?:b|)(?:(a)|(a)){2})+")
        self.assertFalse(result.safe)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})

    def test_nested_separator_requires_unique_body_without_alternation_sites(self):
        result = analyze_regex(r"(?:a{1,2}a?,)+")
        self.assertFalse(result.safe)
        self.assertIn("REDOS_STAR_HEIGHT_NESTED_QUANTIFIER", {finding.code for finding in result.findings})

    def test_budget_exceeded_single_site_body_scan_preserves_unknown(self):
        import pyregexshield.analyzer as analyzer

        original = analyzer._GLU_MAX_POSITIONS
        analyzer._GLU_MAX_POSITIONS = 2
        try:
            result = analyze_regex(r"(?:a(?:a(?:b|c)|),)+")
        finally:
            analyzer._GLU_MAX_POSITIONS = original
        self.assertFalse(result.safe)
        overlapping = [finding for finding in result.findings if finding.code == "REDOS_OVERLAPPING_ALTERNATION"]
        self.assertTrue(overlapping)
        self.assertTrue(any("could not be decided" in finding.message for finding in overlapping), overlapping)
        control = analyze_regex(r"(?:a(?:a(?:b|c)|),)+")
        self.assertTrue(control.safe)
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in control.findings})


class RoundTenRegressionTests(unittest.TestCase):
    def test_interior_separator_does_not_segment_outer_iteration_boundary(self):
        for pattern in (
            r"(?:(?:a{1,2}){1}=(?:a{1,2}){1})+",
            r"(?:a{1,2}=a{1,2})+",
        ):
            result = analyze_regex(pattern)
            self.assertFalse(result.safe, pattern)
            self.assertIn("REDOS_STAR_HEIGHT_NESTED_QUANTIFIER", {finding.code for finding in result.findings}, pattern)

    def test_exact_count_alternation_in_enclosing_repeat_is_not_exempt(self):
        for pattern in (
            r"(?:(?:(a)|(a)){2})+",
            r"(?:b(?:(a)|(a)){2})+",
        ):
            result = analyze_regex(pattern)
            self.assertFalse(result.safe, pattern)
            self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings}, pattern)

        standalone = analyze_regex(r"(?:(a)|(a)){2}")
        self.assertTrue(standalone.safe)
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in standalone.findings})

        bounded_safe = analyze_regex(r"(?:(?:(a)|(a)){2}){2}")
        self.assertTrue(bounded_safe.safe)
        bounded_overflow = analyze_regex(r"(?:(?:(a)|(a)){2}){4}")
        self.assertFalse(bounded_overflow.safe)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in bounded_overflow.findings})

    def test_disjoint_internal_delimiter_splitting_proves_unique_fields(self):
        for pattern in (
            r"(?:[a-z]+=[0-9]+;)+",
            r"(?:[a-z]+=[a-z]+;)+",
        ):
            result = analyze_regex(pattern)
            self.assertTrue(result.safe, pattern)
            self.assertEqual((), result.findings, pattern)

        unsegmented = analyze_regex(r"(?:[a-z]+=[a-z]+)+")
        self.assertFalse(unsegmented.safe)
        self.assertIn("REDOS_STAR_HEIGHT_NESTED_QUANTIFIER", {finding.code for finding in unsegmented.findings})


class RoundElevenRegressionTests(unittest.TestCase):
    def test_impossible_mandatory_suffix_cannot_suppress_nested_repeat(self):
        for pattern in (
            r"(?:a{1,4}a{1,4}[^\x00-\U0010ffff],)+",
            r"(?:a{1,4}a{1,4}(?:[^\x00-\U0010ffff]|[^\x00-\U0010ffff]),)+",
        ):
            result = analyze_regex(pattern)
            self.assertFalse(result.safe, pattern)
            self.assertIn("REDOS_STAR_HEIGHT_NESTED_QUANTIFIER", {finding.code for finding in result.findings}, pattern)

        separator_probe = analyze_regex(r"(?:a(?:a|)[^\x00-\U0010ffff],)+")
        self.assertFalse(separator_probe.safe)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in separator_probe.findings})

    def test_separator_work_is_shared_bounded_and_fail_closed(self):
        for pattern in (
            r"(?:[a-z]+=[0-9]+;)+",
            r"(?:[a-z]+=[a-z]+;)+",
        ):
            result = analyze_regex(pattern)
            self.assertTrue(result.safe, pattern)
            self.assertEqual((), result.findings, pattern)

        import pyregexshield.analyzer as analyzer

        separators = "".join(chr(0x3000 + index) for index in range(180))
        pattern = "(?:a{1,4}" + separators + "a{1,4})+"
        self.assertLessEqual(len(pattern), 4096)
        original_scan = analyzer._scan_iteration_body
        calls = [0]

        def counting_scan(metrics, sequence, interesting_owners, nullable_owners, budget=None):
            calls[0] += 1
            return original_scan(metrics, sequence, interesting_owners, nullable_owners, budget=budget)

        analyzer._scan_iteration_body = counting_scan
        started = time.monotonic()
        try:
            adversarial = analyze_regex(pattern)
        finally:
            analyzer._scan_iteration_body = original_scan
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.0, elapsed)
        self.assertLessEqual(calls[0], 1 + analyzer._BOUNDARY_MAX_ROTATION_SCANS, calls[0])
        self.assertFalse(adversarial.safe)
        self.assertIn("REDOS_STAR_HEIGHT_NESTED_QUANTIFIER", {finding.code for finding in adversarial.findings})

        from pyregexshield.nodes import RepeatNode, iter_nodes
        from pyregexshield.parser import parse_regex

        adversarial_root = parse_regex(pattern)
        adversarial_metrics = analyzer._Metrics(adversarial_root)
        adversarial_repeat = next(
            node for node in iter_nodes(adversarial_root)
            if isinstance(node, RepeatNode) and node.max_count is None
        )
        adversarial_sequence = analyzer._flatten_concat(adversarial_repeat.child)
        adversarial_budget = analyzer._SeparatorWorkBudget()
        adversarial_scan = original_scan(
            adversarial_metrics,
            adversarial_sequence,
            set(),
            set(),
            budget=adversarial_budget,
        )
        self.assertTrue(adversarial_budget.exhausted)
        self.assertIsNone(adversarial_scan.ambiguity)
        self.assertTrue(adversarial_scan.budget_exhausted)

        cap_separators = "".join(chr(0x3000 + index) for index in range(10))
        cap_pattern = "(?:a{1,4}" + cap_separators + "a{1,4})+"
        root = parse_regex(cap_pattern)
        metrics = analyzer._Metrics(root)
        repeat = next(node for node in iter_nodes(root) if isinstance(node, RepeatNode) and node.max_count is None)
        sequence = analyzer._flatten_concat(repeat.child)
        proof = analyzer._IterationBodyScan(False, False, (), 0, len(sequence))
        budget = analyzer._SeparatorWorkBudget()
        calls[0] = 0
        analyzer._scan_iteration_body = counting_scan
        try:
            segmented = analyzer._outer_iteration_boundary_segmented(
                metrics,
                sequence,
                body_scan=proof,
                budget=budget,
            )
        finally:
            analyzer._scan_iteration_body = original_scan
        self.assertFalse(segmented)
        self.assertFalse(budget.exhausted)
        self.assertEqual(analyzer._BOUNDARY_MAX_ROTATION_SCANS, calls[0], calls[0])

        original_limit = analyzer._SEPARATOR_WORK_MAX_UNITS
        analyzer._SEPARATOR_WORK_MAX_UNITS = 1
        try:
            starved = analyze_regex(r"(?:[a-z]+=[0-9]+;)+")
        finally:
            analyzer._SEPARATOR_WORK_MAX_UNITS = original_limit
        self.assertFalse(starved.safe)
        self.assertIn("REDOS_STAR_HEIGHT_NESTED_QUANTIFIER", {finding.code for finding in starved.findings})

    def test_atomic_and_possessive_barriers_stop_enclosing_branch_work(self):
        atomic = analyze_regex(r"(?>(?:(a)|(a)){2})+")
        self.assertTrue(atomic.safe)
        self.assertEqual((), atomic.findings)

        possessive = analyze_regex(r"(?:(?:(a)|(a)){2})++")
        self.assertTrue(possessive.safe)
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in possessive.findings})

        non_atomic = analyze_regex(r"(?:(?:(a)|(a)){2})+")
        self.assertFalse(non_atomic.safe)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in non_atomic.findings})


class RoundTwelveRegressionTests(unittest.TestCase):
    def test_zero_min_repeat_preserves_impossible_body_alternation(self):
        for pattern in (
            r"(?:(?:a|a)[^\s\S])*",
            r"(?:(?:a|aa)[^\s\S])*",
        ):
            result = analyze_regex(pattern)
            self.assertFalse(result.safe, pattern)
            self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings}, pattern)

    def test_separator_budget_exhaustion_preserves_alternation_candidate(self):
        import pyregexshield.analyzer as analyzer

        pattern = r"(?:a(?:a|),)+"
        original_limit = analyzer._SEPARATOR_WORK_MAX_UNITS
        analyzer._SEPARATOR_WORK_MAX_UNITS = 1
        try:
            exhausted = analyze_regex(pattern)
        finally:
            analyzer._SEPARATOR_WORK_MAX_UNITS = original_limit
        self.assertFalse(exhausted.safe)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in exhausted.findings})

        control = analyze_regex(pattern)
        self.assertTrue(control.safe)
        self.assertNotIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in control.findings})

    def test_separator_work_precharges_skips_positions_and_rotation_copies(self):
        import pyregexshield.analyzer as analyzer
        from pyregexshield.charset import CharSet
        from pyregexshield.nodes import AnchorNode, ConcatNode, LiteralNode

        anchor = AnchorNode("start", (0, 1), 0)
        literal = LiteralNode("a", (1, 2), 0)
        root = ConcatNode((anchor, literal), (0, 2), 0)
        metrics = analyzer._Metrics(root)

        overlap_budget = analyzer._SeparatorWorkBudget(limit=1)
        self.assertTrue(analyzer._sequence_overlaps(
            metrics,
            [anchor, literal],
            0,
            2,
            CharSet.from_char("x"),
            overlap_budget,
        ))
        self.assertTrue(overlap_budget.exhausted)

        positions_budget = analyzer._SeparatorWorkBudget(limit=1)
        self.assertIsNone(analyzer._simple_core_positions(metrics, [anchor, literal], 0, 2, positions_budget))
        self.assertTrue(positions_budget.exhausted)

        comma = LiteralNode(",", (0, 1), 0)
        left = LiteralNode("a", (1, 2), 0)
        right = LiteralNode("b", (2, 3), 0)
        rotation_root = ConcatNode((comma, left, right), (0, 3), 0)
        rotation_metrics = analyzer._Metrics(rotation_root)
        slice_count = [0]

        class TrackingList(list):
            def __getitem__(self, index):
                if isinstance(index, slice):
                    slice_count[0] += 1
                return super().__getitem__(index)

        rotation_budget = analyzer._SeparatorWorkBudget(limit=3)
        segmented = analyzer._outer_iteration_boundary_segmented(
            rotation_metrics,
            TrackingList([comma, left, right]),
            body_scan=None,
            budget=rotation_budget,
        )
        self.assertFalse(segmented)
        self.assertTrue(rotation_budget.exhausted)
        self.assertEqual(0, slice_count[0])


class RoundThirteenRegressionTests(unittest.TestCase):
    def test_nonnullable_disjoint_alternation_without_candidate_never_scans_body(self):
        import pyregexshield.analyzer as analyzer

        original_scan = analyzer._scan_iteration_body
        calls = [0]

        def counting_scan(metrics, sequence, interesting_owners, nullable_owners, budget=None):
            calls[0] += 1
            return original_scan(metrics, sequence, interesting_owners, nullable_owners, budget=budget)

        analyzer._scan_iteration_body = counting_scan
        try:
            result = analyze_regex(r"(?:(?:a|b),)+")
        finally:
            analyzer._scan_iteration_body = original_scan
        self.assertEqual(0, calls[0])
        self.assertTrue(result.safe)
        self.assertEqual((), result.findings)

        calls[0] = 0
        analyzer._scan_iteration_body = counting_scan
        try:
            overlapping = analyze_regex(r"(?:(?:a|a),)+")
        finally:
            analyzer._scan_iteration_body = original_scan
        self.assertEqual(1, calls[0])
        self.assertFalse(overlapping.safe)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in overlapping.findings})


class AnalyzerCoreTests(unittest.TestCase):
    def test_result_is_frozen(self):
        result = analyze_regex("abc")
        with self.assertRaises(FrozenInstanceError):
            result.safe = False

    def test_finding_is_frozen(self):
        finding = Finding("REDOS_SYNTAX_ERROR", "critical", "message", (0, 1), "fix")
        with self.assertRaises(FrozenInstanceError):
            finding.message = "changed"

    def test_finding_rejects_bad_severity(self):
        with self.assertRaises(ValueError):
            Finding("X", "notice", "message", (0, 1), "fix")

    def test_finding_rejects_bad_span(self):
        with self.assertRaises(ValueError):
            Finding("X", "low", "message", (2, 1), "fix")

    def test_safe_result_shape(self):
        result = analyze_regex(r"^[a-z]+$")
        self.assertTrue(result.safe)
        self.assertEqual(result.risk_level, "safe")
        self.assertEqual(result.score, 0)
        self.assertEqual(result.findings, ())
        self.assertIsNone(result.attack_hint)
        self.assertEqual(result.stats["pattern_length"], 8)

    def test_unsafe_result_shape(self):
        result = analyze_regex(r"(a+)+")
        self.assertFalse(result.safe)
        self.assertEqual(result.risk_level, "critical")
        self.assertEqual(result.score, 100)
        self.assertEqual(len(result.findings), 1)
        self.assertIsNotNone(result.attack_hint)
        self.assertEqual(result.stats["quantifier_count"], 2)

    def test_stats_counts(self):
        result = analyze_regex(r"(a|b)c(d)e")
        self.assertEqual(result.stats["group_count"], 2)
        self.assertEqual(result.stats["alternation_count"], 1)
        self.assertGreaterEqual(result.stats["node_count"], 6)
        self.assertGreaterEqual(result.stats["depth"], 2)

    def test_ignorecase_flag_changes_overlap(self):
        plain = analyze_regex(r"(a|A)+")
        folded = analyze_regex(r"(a|A)+", flags=re.IGNORECASE)
        self.assertTrue(plain.safe)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in folded.findings})

    def test_dotall_changes_overlap(self):
        plain = analyze_regex("(.|\\n)+")
        dotall = analyze_regex("(.|\\n)+", flags=re.DOTALL)
        self.assertFalse(plain.findings)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in dotall.findings})

    def test_ascii_shorthand_overlap_still_detected(self):
        result = analyze_regex(r"(\w|\d)+", flags=re.ASCII)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})

    def test_scoped_ignorecase_changes_overlap(self):
        result = analyze_regex(r"(?i:(a|A)+)")
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})

    def test_plain_inline_ignorecase_is_global(self):
        result = analyze_regex(r"((?i)a|A)+")
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})

    def test_low_finding_is_not_blocking_by_default(self):
        result = analyze_regex(".*\\n.*")
        self.assertTrue(result.safe)
        self.assertEqual(result.risk_level, "low")
        self.assertTrue(result.findings)

    def test_low_finding_blocks_in_strict_mode(self):
        result = analyze_regex(".*\\n.*", policy=RegexPolicy().strict())
        self.assertFalse(result.safe)
        self.assertEqual(result.risk_level, "low")

    def test_syntax_error_is_fail_closed(self):
        result = analyze_regex("(")
        self.assertFalse(result.safe)
        self.assertEqual(result.risk_level, "critical")
        self.assertEqual(result.findings[0].code, "REDOS_SYNTAX_ERROR")

    def test_pattern_length_error_is_fail_closed(self):
        result = analyze_regex("abcde", policy=RegexPolicy(max_pattern_length=4))
        self.assertFalse(result.safe)
        self.assertEqual(result.findings[0].code, "REDOS_PATTERN_TOO_LONG")

    def test_depth_error_is_fail_closed(self):
        result = analyze_regex("(((a)))", policy=RegexPolicy(max_depth=2))
        self.assertFalse(result.safe)
        self.assertEqual(result.findings[0].code, "REDOS_EXCESSIVE_DEPTH")

    def test_invalid_pattern_type(self):
        with self.assertRaises(TypeError):
            analyze_regex(b"abc")

    def test_invalid_flags_type(self):
        with self.assertRaises(TypeError):
            analyze_regex("abc", flags="i")

    def test_analysis_result_type(self):
        self.assertIsInstance(analyze_regex("a"), AnalysisResult)

    def test_many_alternation_branches_are_bounded(self):
        pattern = "(" + "|".join(chr(0x1000 + index) for index in range(300)) + ")+"
        start = time.perf_counter()
        result = analyze_regex(pattern)
        self.assertTrue(result.safe)
        self.assertLess(time.perf_counter() - start, 1.0)

    def test_many_literals_are_bounded(self):
        start = time.perf_counter()
        result = analyze_regex("[a-z]" * 500)
        self.assertTrue(result.safe)
        self.assertLess(time.perf_counter() - start, 1.0)

    def test_pathological_nested_input_fails_fast(self):
        start = time.perf_counter()
        result = analyze_regex("(a|" * 200)
        self.assertFalse(result.safe)
        self.assertLess(time.perf_counter() - start, 1.0)

    def test_atomic_group_suppresses_inner_backtracking_split(self):
        result = analyze_regex(r"(?>a+)+")
        self.assertNotIn("REDOS_STAR_HEIGHT_NESTED_QUANTIFIER", {finding.code for finding in result.findings})

    def test_possessive_inner_repeat_suppresses_split(self):
        result = analyze_regex(r"(a++)+")
        self.assertNotIn("REDOS_STAR_HEIGHT_NESTED_QUANTIFIER", {finding.code for finding in result.findings})

    def test_disjoint_suffix_separator_is_safe(self):
        self.assertEqual(analyze_regex(r"(?:[a-z]+,)+").findings, ())

    def test_disjoint_prefix_separator_is_safe(self):
        self.assertEqual(analyze_regex(r"(?:,[a-z]+)+").findings, ())

    def test_optional_separator_does_not_protect(self):
        result = analyze_regex(r"(?:a+;?)+")
        self.assertIn("REDOS_STAR_HEIGHT_NESTED_QUANTIFIER", {finding.code for finding in result.findings})

    def test_classic_email_shape_detected(self):
        result = analyze_regex(r"^([\w.]+)@([\w.]+)\.([a-z]+)$")
        self.assertFalse(result.safe)

    def test_classic_data_url_wildcard_detected(self):
        result = analyze_regex(r".*data:.*base64.*")
        self.assertIn("REDOS_OVERLAPPING_ADJACENT_QUANTIFIERS", {finding.code for finding in result.findings})

    def test_nested_bounded_expansion_detected(self):
        result = analyze_regex(r"(a{101}){101}")
        self.assertIn("REDOS_EXCESSIVE_REPETITION_BOUND", {finding.code for finding in result.findings})

    def test_excessive_hard_quantifier_fail_closed(self):
        result = analyze_regex(r"a{0,1000000}")
        self.assertFalse(result.safe)
        self.assertEqual(result.findings[0].code, "REDOS_EXCESSIVE_REPETITION_BOUND")

    def test_safe_small_bounded_adjacent_repeats(self):
        self.assertEqual(analyze_regex(r"a{1,4}a{1,4}").findings, ())

    def test_multiple_findings_are_sorted_by_span(self):
        result = analyze_regex(r"(a+)\1.*.*")
        spans = [finding.span for finding in result.findings]
        self.assertEqual(spans, sorted(spans))

class AnalyzerAdversarialRegressionTests(unittest.TestCase):
    def test_scoped_unicode_overrides_outer_ascii_for_overlap(self):
        result = analyze_regex(r"(?u:(\w|[α-ω])+)", flags=re.ASCII)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})
        self.assertFalse(result.safe)

    def test_ascii_ignorecase_does_not_use_unicode_casefolding(self):
        result = analyze_regex(r"(k|\u212a)+", flags=re.IGNORECASE | re.ASCII)
        self.assertEqual(result.findings, ())
        self.assertTrue(result.safe)

    def test_unicode_ignorecase_uses_unicode_casefolding(self):
        result = analyze_regex(r"(k|\u212a)+", flags=re.IGNORECASE)
        self.assertIn("REDOS_OVERLAPPING_ALTERNATION", {finding.code for finding in result.findings})
        self.assertFalse(result.safe)
