"""Static ReDoS analysis for parsed Python regular expressions."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from types import MappingProxyType
from typing import Dict, Optional, Tuple

from .charset import CharSet, UNICODE_MAX, dot_charset, shorthand_charset
from .errors import RegexPatternError
from .nodes import (
    AlternationNode,
    AnchorNode,
    BackReferenceNode,
    CharClassNode,
    ConcatNode,
    ConditionalNode,
    DotNode,
    GroupNode,
    LiteralNode,
    Node,
    RepeatNode,
    is_zero_width,
    iter_nodes,
    node_children,
)
from .parser import parse_regex, scan_plain_inline_flags
from .policy import DEFAULT_POLICY, SEVERITY_ORDER, RegexPolicy

_INFINITY_CAP = 10 ** 12


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str
    span: Tuple[int, int]
    remediation: str

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_ORDER or self.severity == "info":
            raise ValueError("severity must be low, medium, high, or critical")
        if len(self.span) != 2 or self.span[0] < 0 or self.span[1] < self.span[0]:
            raise ValueError("span must be a valid (start, end) pair")


@dataclass(frozen=True)
class AnalysisResult:
    safe: bool
    risk_level: str
    score: int
    findings: Tuple[Finding, ...]
    stats: object
    attack_hint: Optional[str] = None
    fingerprint: str = ""


class _Metrics:
    def __init__(self, root: Node) -> None:
        self.root = root
        self.groups_by_index = {}
        self.groups_by_name = {}
        self.parent = {}
        self._first_cache = {}
        self._nullable_cache = {}
        self._nullable_in_progress = set()
        self._nullable_steps = 0
        self._width_cache = {}
        self._width_in_progress = set()
        self._exact_width_cache = {}
        self._exact_width_in_progress = set()
        self._alphabet_cache = {}
        self._branch_work_cache = {}
        self._boundary_segmentation_cache = {}
        self._iteration_body_scan_cache = {}
        self._iteration_body_scan_budgets = {}
        self._build_indexes(root, None)
        self._node_count = sum(1 for _node in iter_nodes(root))
        self._nullable_step_budget = max(128, self._node_count * 8)

    def _build_indexes(self, node: Node, parent: Optional[Node]) -> None:
        self.parent[id(node)] = parent
        if isinstance(node, GroupNode) and node.kind == "capture":
            if node.index is not None:
                self.groups_by_index[node.index] = node
            if node.name is not None:
                self.groups_by_name[node.name] = node
        for child in node_children(node):
            self._build_indexes(child, node)

    def resolve_reference(self, ref):
        if isinstance(ref, int):
            return self.groups_by_index.get(ref)
        return self.groups_by_name.get(ref)

    def first(self, node: Node) -> CharSet:
        return self._first(node, frozenset())

    def _first(self, node: Node, visiting) -> CharSet:
        key = id(node)
        if key in self._first_cache:
            return self._first_cache[key]

        if isinstance(node, LiteralNode):
            result = CharSet.from_char(node.char)
            if node.flags & re.IGNORECASE:
                result = result.ignorecase_closure(bool(node.flags & re.ASCII))
        elif isinstance(node, DotNode):
            result = dot_charset(node.flags)
        elif isinstance(node, CharClassNode):
            result = charclass_charset(node)
        elif isinstance(node, AnchorNode):
            result = CharSet.empty()
        elif isinstance(node, BackReferenceNode):
            target = self.resolve_reference(node.ref)
            if target is None or id(target) in visiting:
                result = CharSet.full()
            else:
                result = self._first(target.child, visiting | frozenset((id(target),)))
        elif isinstance(node, GroupNode):
            if node.kind in ("lookahead", "negative_lookahead", "lookbehind", "negative_lookbehind"):
                result = CharSet.empty()
            else:
                result = self._first(node.child, visiting)
        elif isinstance(node, ConditionalNode):
            result = self._first(node.yes, visiting)
            if node.no is not None:
                result = result.union(self._first(node.no, visiting))
        elif isinstance(node, ConcatNode):
            result = CharSet.empty()
            for child in node.items:
                result = result.union(self._first(child, visiting))
                if not self.nullable(child):
                    break
        elif isinstance(node, AlternationNode):
            result = CharSet.empty()
            for branch in node.branches:
                result = result.union(self._first(branch, visiting))
        elif isinstance(node, RepeatNode):
            result = self._first(node.child, visiting)
        else:
            result = CharSet.empty()

        self._first_cache[key] = result
        return result

    def nullable(self, node: Node) -> bool:
        key = id(node)
        if key in self._nullable_cache:
            return self._nullable_cache[key]
        if key in self._nullable_in_progress:
            return True
        if self._nullable_steps >= self._nullable_step_budget:
            return True
        self._nullable_steps += 1
        self._nullable_in_progress.add(key)
        try:
            result = self._nullable(node, frozenset())
        finally:
            self._nullable_in_progress.remove(key)
        self._nullable_cache[key] = result
        return result

    def _nullable(self, node: Node, visiting) -> bool:
        if isinstance(node, (LiteralNode, DotNode, CharClassNode)):
            return False
        if isinstance(node, AnchorNode):
            return True
        if isinstance(node, BackReferenceNode):
            target = self.resolve_reference(node.ref)
            if target is None or id(target) in visiting:
                return False
            return self.nullable(target.child)
        if isinstance(node, GroupNode):
            if node.kind in ("lookahead", "negative_lookahead", "lookbehind", "negative_lookbehind"):
                return True
            return self.nullable(node.child)
        if isinstance(node, ConditionalNode):
            return self.nullable(node.yes) or (node.no is not None and self.nullable(node.no))
        if isinstance(node, ConcatNode):
            return all(self.nullable(child) for child in node.items)
        if isinstance(node, AlternationNode):
            return any(self.nullable(branch) for branch in node.branches)
        if isinstance(node, RepeatNode):
            return node.min_count == 0 or self.nullable(node.child)
        return False

    def width(self, node: Node) -> Tuple[int, Optional[int]]:
        key = id(node)
        if key in self._width_cache:
            return self._width_cache[key]
        if key in self._width_in_progress:
            return 0, None
        self._width_in_progress.add(key)
        try:
            result = self._width(node, frozenset())
        finally:
            self._width_in_progress.remove(key)
        self._width_cache[key] = result
        return result

    @staticmethod
    def _sat_add(left: int, right: int) -> int:
        return min(_INFINITY_CAP, left + right)

    @staticmethod
    def _sat_mul(left: int, right: int) -> int:
        if not left or not right:
            return 0
        if left >= _INFINITY_CAP or right >= _INFINITY_CAP or left * right > _INFINITY_CAP:
            return _INFINITY_CAP
        return left * right

    def _width(self, node: Node, visiting) -> Tuple[int, Optional[int]]:
        if isinstance(node, (LiteralNode, DotNode, CharClassNode)):
            return 1, 1
        if isinstance(node, AnchorNode):
            return 0, 0
        if isinstance(node, BackReferenceNode):
            target = self.resolve_reference(node.ref)
            if target is None or id(target) in visiting:
                return 0, None
            return self.width(target.child)
        if isinstance(node, GroupNode):
            if node.kind in ("lookahead", "negative_lookahead", "lookbehind", "negative_lookbehind"):
                return 0, 0
            return self.width(node.child)
        if isinstance(node, ConditionalNode):
            yes = self.width(node.yes)
            no = self.width(node.no) if node.no is not None else (0, 0)
            maximum = None if yes[1] is None or no[1] is None else max(yes[1], no[1])
            return min(yes[0], no[0]), maximum
        if isinstance(node, ConcatNode):
            minimum = 0
            maximum = 0
            unbounded = False
            for child in node.items:
                child_min, child_max = self.width(child)
                minimum = self._sat_add(minimum, child_min)
                if child_max is None:
                    unbounded = True
                else:
                    maximum = self._sat_add(maximum, child_max)
            return minimum, None if unbounded else maximum
        if isinstance(node, AlternationNode):
            if not node.branches:
                return 0, 0
            widths = [self.width(branch) for branch in node.branches]
            minimum = min(item[0] for item in widths)
            maximum = None if any(item[1] is None for item in widths) else max(item[1] for item in widths)
            return minimum, maximum
        if isinstance(node, RepeatNode):
            child_min, child_max = self.width(node.child)
            minimum = self._sat_mul(child_min, node.min_count)
            if node.max_count is None or child_max is None:
                maximum = None if node.max_count != 0 else 0
            else:
                maximum = self._sat_mul(child_max, node.max_count)
            return minimum, maximum
        return 0, 0

    def exact_width(self, node: Node) -> Optional[int]:
        key = id(node)
        if key in self._exact_width_cache:
            return self._exact_width_cache[key]
        if key in self._exact_width_in_progress:
            return None
        self._exact_width_in_progress.add(key)
        try:
            result = self._exact_width(node)
        finally:
            self._exact_width_in_progress.remove(key)
        self._exact_width_cache[key] = result
        return result

    def _exact_width(self, node: Node) -> Optional[int]:
        if isinstance(node, (LiteralNode, DotNode, CharClassNode)):
            return 1
        if isinstance(node, AnchorNode):
            return 0
        if isinstance(node, BackReferenceNode):
            target = self.resolve_reference(node.ref)
            if target is None:
                return None
            return self.exact_width(target.child)
        if isinstance(node, GroupNode):
            if node.kind in ("lookahead", "negative_lookahead", "lookbehind", "negative_lookbehind"):
                return 0
            return self.exact_width(node.child)
        if isinstance(node, ConditionalNode):
            yes = self.exact_width(node.yes)
            no = self.exact_width(node.no) if node.no is not None else 0
            if yes is None or no is None or yes != no:
                return None
            return yes
        if isinstance(node, ConcatNode):
            total = 0
            for child in node.items:
                width = self.exact_width(child)
                if width is None:
                    return None
                total += width
            return total
        if isinstance(node, AlternationNode):
            if not node.branches:
                return 0
            widths = [self.exact_width(branch) for branch in node.branches]
            first = widths[0]
            if first is None or any(width != first for width in widths[1:]):
                return None
            return first
        if isinstance(node, RepeatNode):
            if node.min_count != node.max_count:
                return None
            if node.min_count == 0:
                return 0
            width = self.exact_width(node.child)
            if width is None:
                return None
            return width * node.min_count
        return None

    def alphabet(self, node: Node) -> CharSet:
        """Conservative union of every character a node can consume."""

        key = id(node)
        if key in self._alphabet_cache:
            return self._alphabet_cache[key]
        result = CharSet.empty()
        if isinstance(node, (LiteralNode, DotNode, CharClassNode, BackReferenceNode)):
            result = self.first(node)
        for child in node_children(node):
            result = result.union(self.alphabet(child))
        self._alphabet_cache[key] = result
        return result

    def has_atomic_ancestor_within(self, node: Node, boundary: Node) -> bool:
        current = self.parent.get(id(node))
        boundary_id = id(boundary)
        while current is not None:
            if isinstance(current, GroupNode) and current.kind == "atomic":
                return True
            if id(current) == boundary_id:
                break
            current = self.parent.get(id(current))
        return False


def charclass_charset(node: CharClassNode) -> CharSet:
    # Normalize once at the end: a union per item is quadratic for long classes.
    ranges = []
    for item in node.items:
        if item.kind == "literal":
            ranges.append((ord(item.value), ord(item.value)))
        elif item.kind == "range":
            start, end = item.value
            ranges.append((ord(start), ord(end)))
        elif item.kind == "shorthand":
            ranges.extend(shorthand_charset(item.value, node.flags).ranges)
    result = CharSet(tuple(ranges))
    if node.flags & re.IGNORECASE:
        result = result.ignorecase_closure(bool(node.flags & re.ASCII))
    if node.negated:
        result = result.complement()
    return result


def _is_multiple_repeat(node: RepeatNode) -> bool:
    return node.max_count is None or node.max_count > 1


def _is_variable_repeat(node: RepeatNode) -> bool:
    return node.max_count is None or node.max_count != node.min_count


def _is_significant_adjacent_repeat(node: RepeatNode) -> bool:
    """Return whether a variable repeat can create asymptotic splitting work.

    A small bounded pair such as a{1,4}a{1,4} has a fixed maximum input width
    and is noisy rather than dangerous. Sixteen or more possible repetitions
    leaves enough branch combinations to matter in a 64 KiB input budget.
    """

    return _is_variable_repeat(node) and (node.max_count is None or node.max_count >= 16)


def _unwrap_analysis_transparent(node: Node) -> Node:
    """Remove grouping and exact-once repeats that cannot create a choice point."""

    while True:
        if isinstance(node, GroupNode) and node.kind in ("capture", "noncapture"):
            node = node.child
            continue
        if (
            isinstance(node, RepeatNode)
            and node.min_count == 1
            and node.max_count == 1
            and not node.possessive
        ):
            node = node.child
            continue
        return node


def _flatten_concat(node: Node):
    node = _unwrap_analysis_transparent(node)
    if isinstance(node, ConcatNode):
        result = []
        for child in node.items:
            result.extend(_flatten_concat(child))
        return result
    return [node]


def _surface_repeat(node: Node) -> Optional[RepeatNode]:
    node = _unwrap_analysis_transparent(node)
    if isinstance(node, RepeatNode):
        return node
    return None


def _surface_repeats(node: Node) -> Tuple[RepeatNode, ...]:
    """Return the repeats that can stand for a whole item.

    An optional group or an alternation, as in (?:a+)?a+ and (?:a+|c)a+, does not
    separate the repetition inside it from the next item.
    """

    found = []
    pending = [node]
    while pending:
        current = _unwrap_analysis_transparent(pending.pop())
        if isinstance(current, AlternationNode):
            pending.extend(reversed(current.branches))
        elif isinstance(current, RepeatNode):
            if current.max_count == 1 and not current.possessive:
                pending.append(current.child)
            else:
                found.append(current)
    return tuple(found)


def _overlapping_adjacent_pair(metrics: _Metrics, lefts, rights):
    lefts = [(item, _repeat_alphabet(metrics, item)) for item in lefts if _is_significant_adjacent_repeat(item)]
    rights = [(item, _repeat_alphabet(metrics, item)) for item in rights if _is_significant_adjacent_repeat(item)]
    if not lefts or not rights:
        return None
    every_right = CharSet(tuple(span for _item, alphabet in rights for span in alphabet.ranges))
    for left, left_alphabet in lefts:
        if not left_alphabet.overlaps(every_right):
            continue
        left_suffix = _repeat_edge_separator(metrics, left, "suffix")
        for right, right_alphabet in rights:
            if not left_alphabet.overlaps(right_alphabet):
                continue
            right_prefix = _repeat_edge_separator(metrics, right, "prefix")
            if not right_prefix.is_empty() and not right_prefix.overlaps(left_alphabet):
                continue
            if not left_suffix.is_empty() and not left_suffix.overlaps(right_alphabet):
                continue
            return left, right
    return None


def _mandatory_separator_between(metrics: _Metrics, items, start: int, end: int, left_alphabet: CharSet, right_alphabet: CharSet) -> bool:
    for item in items[start:end]:
        if is_zero_width(item):
            continue
        minimum, _maximum = metrics.width(item)
        if minimum < 1:
            continue
        separator_alphabet = metrics.alphabet(item)
        if separator_alphabet.is_empty():
            continue
        if not separator_alphabet.overlaps(left_alphabet) and not separator_alphabet.overlaps(right_alphabet):
            return True
    return False


def _repeat_alphabet(metrics: _Metrics, repeat: RepeatNode) -> CharSet:
    return metrics.alphabet(repeat.child)


def _repeat_edge_separator(metrics: _Metrics, repeat: RepeatNode, edge: str) -> CharSet:
    """Return the mandatory first or last consumed alphabet in one iteration."""

    sequence = _flatten_concat(repeat.child)
    if edge == "prefix":
        candidates = sequence
    else:
        candidates = reversed(sequence)
    for candidate in candidates:
        if is_zero_width(candidate):
            continue
        minimum, _maximum = metrics.width(candidate)
        if minimum < 1:
            return CharSet.empty()
        return metrics.alphabet(candidate)
    return CharSet.empty()


_SEPARATOR_WORK_MAX_UNITS = 2048
_BOUNDARY_MAX_ROTATION_SCANS = 4
_BOUNDARY_ROTATION_SCAN_COST = 24


class _SeparatorWorkBudget:
    """One shared bound for separator isolation, splitting, and rotation work."""

    def __init__(self, limit=None):
        self.limit = _SEPARATOR_WORK_MAX_UNITS if limit is None else limit
        self.used = 0
        self.exhausted = False

    def charge(self, units=1) -> bool:
        if self.exhausted:
            return False
        if units < 0 or self.used + units > self.limit:
            self.exhausted = True
            return False
        self.used += units
        return True


def _outer_iteration_boundary_segmented(metrics: _Metrics, sequence, body_scan=None, budget=None) -> bool:
    """Return whether a fixed disjoint separator pins every iteration boundary.

    Edge separators are checked first because each costs only one pass over the
    iteration body. Interior separators additionally need a positive scan of
    the rotated inter-separator body. Every comparison and rotation charges the
    shared budget, and exhaustion is not a proof of segmentation.
    """

    if budget is None:
        budget = _SeparatorWorkBudget()
    consuming = []
    for index, item in enumerate(sequence):
        if is_zero_width(item) or not _can_consume(metrics, item):
            continue
        consuming.append(index)
    if len(consuming) < 2:
        return False

    first_edge = consuming[0]
    last_edge = consuming[-1]
    candidate_order = [first_edge]
    if last_edge != first_edge:
        candidate_order.append(last_edge)
    candidate_order.extend(
        index for index in consuming
        if index != first_edge and index != last_edge
    )
    body_unique = (
        body_scan is not None
        and body_scan.ambiguity is False
        and not body_scan.nonviable
        and not body_scan.budget_exhausted
    )
    rotation_scans = 0

    for separator_index in candidate_order:
        if not budget.charge():
            return False
        separator = _fixed_edge_alphabet(metrics, sequence[separator_index])
        if separator is None:
            continue
        isolated = True
        for index in consuming:
            if index == separator_index:
                continue
            if not budget.charge():
                return False
            if separator.overlaps(metrics.alphabet(sequence[index])):
                isolated = False
                break
        if not isolated:
            continue
        if body_unique and separator_index in (first_edge, last_edge):
            return True
        if rotation_scans >= _BOUNDARY_MAX_ROTATION_SCANS:
            return False
        rotation_scans += 1
        if not budget.charge(max(_BOUNDARY_ROTATION_SCAN_COST, len(sequence) - 1)):
            return False
        rotated = sequence[separator_index + 1:] + sequence[:separator_index]
        scan = _scan_iteration_body(metrics, rotated, set(), set(), budget=budget)
        if scan.ambiguity is False and not scan.nonviable and not scan.budget_exhausted:
            return True
        if budget.exhausted:
            return False
    return False


def _cached_outer_iteration_boundary_segmented(metrics: _Metrics, outer_child: Node, sequence, body_scan) -> bool:
    key = id(outer_child)
    if key not in metrics._boundary_segmentation_cache:
        if key not in metrics._iteration_body_scan_budgets:
            metrics._iteration_body_scan_budgets[key] = _SeparatorWorkBudget()
        budget = metrics._iteration_body_scan_budgets[key]
        metrics._boundary_segmentation_cache[key] = _outer_iteration_boundary_segmented(
            metrics,
            sequence,
            body_scan=body_scan,
            budget=budget,
        )
    return metrics._boundary_segmentation_cache[key]


def _nested_separator_guard(metrics: _Metrics, outer_child: Node, nested: RepeatNode) -> bool:
    sequence = _flatten_concat(outer_child)
    index = None
    for position, candidate in enumerate(sequence):
        if candidate is nested:
            index = position
            break
    if index is None:
        return False

    nested_alphabet = metrics.alphabet(nested.child)
    if nested_alphabet.is_empty():
        return False
    scan = _cached_iteration_body_scan(metrics, outer_child, sequence)
    if scan.ambiguity is not False or scan.nonviable:
        return False
    return _cached_outer_iteration_boundary_segmented(metrics, outer_child, sequence, scan)


def _detect_nested_quantifiers(root: Node, metrics: _Metrics, findings) -> None:
    reported = set()
    for node in iter_nodes(root):
        if not isinstance(node, RepeatNode):
            continue
        if node.possessive or not _is_multiple_repeat(node):
            continue
        nested_repeats = []
        for descendant in iter_nodes(node.child):
            if not isinstance(descendant, RepeatNode):
                continue
            if descendant.possessive or not _is_variable_repeat(descendant):
                continue
            if metrics.has_atomic_ancestor_within(descendant, node.child):
                continue
            nested_repeats.append(descendant)
        if not nested_repeats:
            continue
        unguarded = [
            nested for nested in nested_repeats
            if not _nested_separator_guard(metrics, node.child, nested)
        ]
        if not unguarded:
            continue
        key = (node.span, "nested")
        if key in reported:
            continue
        reported.add(key)
        nullable_inner = any(metrics.nullable(nested.child) or nested.min_count == 0 for nested in unguarded)
        severity = "critical" if nullable_inner or any(nested.max_count is None for nested in unguarded) else "high"
        findings.append(Finding(
            "REDOS_STAR_HEIGHT_NESTED_QUANTIFIER",
            severity,
            "Nested repetition can divide one input run into many backtracking splits",
            node.span,
            "Remove the nested quantifier, make the repeated separator explicit, or use an atomic or possessive construct after verifying runtime support",
        ))


def _transparent_alternation_child(node: Node) -> Optional[AlternationNode]:
    node = _unwrap_analysis_transparent(node)
    if isinstance(node, AlternationNode):
        return node
    return None


_GLU_MAX_POSITIONS = 256
_GLU_MAX_REPEAT_COPIES = 32
_GLU_MAX_PRODUCT_STEPS = 200000
_GLU_MAX_COMPILE_VISITS = 2048
_BRANCH_FIRST_MAX_EVENTS = 200000
_BRANCH_FIRST_MAX_PAIR_CHECKS = 100000


class _GluBudget:
    def __init__(self, root_repeat: Optional[RepeatNode] = None):
        self.positions = 0
        self.visits = 0
        self.exhausted = False
        self.root_repeat_id = id(root_repeat) if root_repeat is not None else None

    def enter_node(self) -> bool:
        if self.exhausted or self.visits >= _GLU_MAX_COMPILE_VISITS:
            self.exhausted = True
            return False
        self.visits += 1
        return True

    def allocate_position(self) -> bool:
        if self.exhausted or self.positions >= _GLU_MAX_POSITIONS:
            self.exhausted = True
            return False
        self.positions += 1
        return True


class _GluFragment:
    def __init__(self, nullable, first, last, follow, chars, empty_paths, unsupported=False, empty_choice=False, viable=True):
        self.nullable = nullable
        self.first = first
        self.last = last
        self.follow = follow
        self.chars = chars
        self.empty_paths = empty_paths
        self.unsupported = unsupported
        self.empty_choice = empty_choice
        self.viable = viable


def _glu_zero():
    return _GluFragment(True, set(), set(), {}, {}, 1)


def _glu_unknown():
    return _GluFragment(False, set(), set(), {}, {}, 0, True)


def _glu_union_parts(left, right):
    follow = {}
    for source in (left.follow, right.follow):
        for position, targets in source.items():
            follow.setdefault(position, set()).update(targets)
    chars = dict(left.chars)
    chars.update(right.chars)
    return follow, chars


def _glu_alt(left, right):
    follow, chars = _glu_union_parts(left, right)
    empty_paths = min(2, left.empty_paths + right.empty_paths)
    return _GluFragment(
        left.nullable or right.nullable,
        set(left.first | right.first),
        set(left.last | right.last),
        follow,
        chars,
        empty_paths,
        left.unsupported or right.unsupported,
        left.empty_choice or right.empty_choice or empty_paths >= 2,
        viable=left.viable or right.viable,
    )


def _glu_concat(left, right):
    follow, chars = _glu_union_parts(left, right)
    for position in left.last:
        follow.setdefault(position, set()).update(right.first)
    empty_paths = min(2, left.empty_paths * right.empty_paths)
    viable = left.viable and right.viable
    return _GluFragment(
        left.nullable and right.nullable,
        set(left.first | (right.first if left.nullable else set())),
        set(right.last | (left.last if right.nullable else set())),
        follow,
        chars,
        empty_paths,
        left.unsupported or right.unsupported,
        empty_paths >= 2 or ((left.empty_choice or right.empty_choice) and viable),
        viable=viable,
    )


def _glu_optional(fragment):
    follow = {}
    for position, targets in fragment.follow.items():
        follow.setdefault(position, set()).update(targets)
    empty_paths = min(2, 1 + fragment.empty_paths)
    return _GluFragment(
        True,
        set(fragment.first),
        set(fragment.last),
        follow,
        dict(fragment.chars),
        empty_paths,
        fragment.unsupported,
        fragment.empty_choice or empty_paths >= 2,
        viable=True,
    )


def _glu_loop(fragment, plus):
    follow = {}
    for position, targets in fragment.follow.items():
        follow.setdefault(position, set()).update(targets)
    for position in fragment.last:
        follow.setdefault(position, set()).update(fragment.first)
    if fragment.empty_paths:
        empty_paths = 2
    else:
        empty_paths = 0 if plus else 1
    return _GluFragment(
        fragment.nullable if plus else True,
        set(fragment.first),
        set(fragment.last),
        follow,
        dict(fragment.chars),
        empty_paths,
        fragment.unsupported,
        fragment.empty_choice or bool(fragment.empty_paths),
        viable=fragment.viable if plus else True,
    )


def _compile_glu_ordered_tail(child: Node, metrics: _Metrics, budget: _GluBudget, count: int):
    if count == 0:
        return _glu_zero()
    fragment = _compile_glu(child, metrics, budget)
    if fragment.unsupported:
        return _glu_unknown()
    rest = _compile_glu_ordered_tail(child, metrics, budget, count - 1)
    if rest.unsupported:
        return _glu_unknown()
    return _glu_optional(_glu_concat(fragment, rest))


def _compile_glu_repeat(node: RepeatNode, metrics: _Metrics, budget: _GluBudget):
    if node.max_count == 0:
        return _glu_zero()
    if node.possessive:
        return _glu_unknown()
    if node.max_count is None and id(node) != budget.root_repeat_id:
        return _glu_unknown()
    if node.max_count is None and node.min_count <= 1:
        fragment = _compile_glu(node.child, metrics, budget)
        if fragment.unsupported:
            return _glu_unknown()
        return _glu_loop(fragment, node.min_count == 1)

    result = _glu_zero()
    if node.max_count is None:
        if node.min_count > _GLU_MAX_REPEAT_COPIES:
            return _glu_unknown()
        for _index in range(node.min_count - 1):
            fragment = _compile_glu(node.child, metrics, budget)
            if fragment.unsupported:
                return _glu_unknown()
            result = _glu_concat(result, fragment)
        fragment = _compile_glu(node.child, metrics, budget)
        if fragment.unsupported:
            return _glu_unknown()
        return _glu_concat(result, _glu_loop(fragment, True))

    if node.max_count > _GLU_MAX_REPEAT_COPIES:
        return _glu_unknown()
    for _index in range(node.min_count):
        fragment = _compile_glu(node.child, metrics, budget)
        if fragment.unsupported:
            return _glu_unknown()
        result = _glu_concat(result, fragment)
    tail_count = node.max_count - node.min_count
    if tail_count:
        tail = _compile_glu_ordered_tail(node.child, metrics, budget, tail_count)
        if tail.unsupported:
            return _glu_unknown()
        result = _glu_concat(result, tail)
    return result


def _compile_glu(node: Node, metrics: _Metrics, budget: _GluBudget):
    if not budget.enter_node():
        return _glu_unknown()
    if isinstance(node, (LiteralNode, DotNode, CharClassNode)):
        if not budget.allocate_position():
            return _glu_unknown()
        position = budget.positions
        charset = metrics.first(node)
        return _GluFragment(False, {position}, {position}, {}, {position: charset}, 0, viable=not charset.is_empty())
    if isinstance(node, (AnchorNode, BackReferenceNode, ConditionalNode)):
        return _glu_unknown()
    if isinstance(node, GroupNode):
        if node.kind in ("atomic", "lookahead", "negative_lookahead", "lookbehind", "negative_lookbehind"):
            return _glu_unknown()
        fragment = _compile_glu(node.child, metrics, budget)
        if fragment.unsupported:
            return _glu_unknown()
        return fragment
    if isinstance(node, ConcatNode):
        result = _glu_zero()
        for child in node.items:
            fragment = _compile_glu(child, metrics, budget)
            if fragment.unsupported:
                return _glu_unknown()
            result = _glu_concat(result, fragment)
        return result
    if isinstance(node, AlternationNode):
        if not node.branches:
            return _glu_zero()
        result = _compile_glu(node.branches[0], metrics, budget)
        if result.unsupported:
            return _glu_unknown()
        for branch in node.branches[1:]:
            fragment = _compile_glu(branch, metrics, budget)
            if fragment.unsupported:
                return _glu_unknown()
            result = _glu_alt(result, fragment)
        return result
    if isinstance(node, RepeatNode):
        return _compile_glu_repeat(node, metrics, budget)
    return _glu_unknown()


def _glu_ambiguous(fragment):
    if fragment.unsupported:
        return None
    if not fragment.viable:
        return None
    if fragment.empty_choice or fragment.empty_paths >= 2:
        return True
    if not fragment.chars:
        return False

    def moves(state):
        if state is None:
            return fragment.first
        return fragment.follow.get(state, set())

    def accepting(state):
        if state is None:
            return fragment.nullable
        return state in fragment.last

    overlap_cache = {}

    def compatible(left, right):
        key = (left, right)
        if key not in overlap_cache:
            overlap_cache[key] = fragment.chars[left].overlaps(fragment.chars[right])
        return overlap_cache[key]

    seen = set()
    stack = [(None, None, False)]
    steps = 0
    while stack:
        left_state, right_state, diverged = stack.pop()
        key = (left_state, right_state, diverged)
        if key in seen:
            continue
        seen.add(key)
        if diverged and accepting(left_state) and accepting(right_state):
            return True
        for left_next in moves(left_state):
            for right_next in moves(right_state):
                steps += 1
                if steps > _GLU_MAX_PRODUCT_STEPS:
                    return None
                if not compatible(left_next, right_next):
                    continue
                next_diverged = diverged or left_next != right_next
                next_key = (left_next, right_next, next_diverged)
                if next_key not in seen:
                    stack.append(next_key)
    return False


def _glu_repeat_ambiguity(repeat: RepeatNode, metrics: _Metrics):
    fragment = _compile_glu(repeat, metrics, _GluBudget(repeat))
    return _glu_ambiguous(fragment)


@dataclass(frozen=True)
class _IterationBodyScan:
    ambiguity: Optional[bool]
    cross_ambiguity: Optional[bool]
    owner_pairs: Tuple[Tuple[int, int], ...]
    core_start: int
    core_end: int
    nonviable: bool = False
    budget_exhausted: bool = False


def _is_deterministic_fixed_node(node: Node) -> bool:
    if isinstance(node, (LiteralNode, DotNode, CharClassNode)):
        return True
    if isinstance(node, GroupNode):
        return node.kind in ("capture", "noncapture") and _is_deterministic_fixed_node(node.child)
    if isinstance(node, ConcatNode):
        return all(_is_deterministic_fixed_node(child) for child in node.items)
    if isinstance(node, RepeatNode):
        return node.min_count == node.max_count and _is_deterministic_fixed_node(node.child)
    return False


def _fixed_node_viable(metrics: _Metrics, node: Node) -> bool:
    if isinstance(node, (LiteralNode, DotNode, CharClassNode)):
        return not metrics.first(node).is_empty()
    if isinstance(node, GroupNode):
        return _fixed_node_viable(metrics, node.child)
    if isinstance(node, ConcatNode):
        return all(_fixed_node_viable(metrics, child) for child in node.items)
    if isinstance(node, RepeatNode):
        return node.min_count == 0 or _fixed_node_viable(metrics, node.child)
    return False


def _node_language_viable(metrics: _Metrics, node: Node) -> bool:
    """Return false only for expressions proven unable to match any input.

    Stateful constructs are treated as viable here. They already make the
    consuming-fragment scan unknown, so this helper only vetoes positive proofs
    for structural impossibility such as a mandatory empty character class.
    """

    if isinstance(node, (LiteralNode, DotNode, CharClassNode)):
        return not metrics.first(node).is_empty()
    if isinstance(node, AnchorNode):
        return True
    if isinstance(node, BackReferenceNode):
        return True
    if isinstance(node, GroupNode):
        if node.kind in ("lookahead", "negative_lookahead", "lookbehind", "negative_lookbehind"):
            return True
        return _node_language_viable(metrics, node.child)
    if isinstance(node, ConditionalNode):
        return True
    if isinstance(node, ConcatNode):
        return all(_node_language_viable(metrics, child) for child in node.items)
    if isinstance(node, AlternationNode):
        if not node.branches:
            return True
        return any(_node_language_viable(metrics, branch) for branch in node.branches)
    if isinstance(node, RepeatNode):
        return node.min_count == 0 or _node_language_viable(metrics, node.child)
    return True


def _sequence_language_viable(metrics: _Metrics, sequence, start: int, end: int) -> bool:
    for index in range(start, end):
        item = sequence[index]
        if is_zero_width(item) or not _can_consume(metrics, item):
            continue
        if not _node_language_viable(metrics, item):
            return False
    return True


_FIXED_PROFILE_MAX_RUNS = 256
_FIXED_OPTIONAL_WORD_MAX_PAIR_CHECKS = _BRANCH_FIRST_MAX_PAIR_CHECKS


def _fixed_profile_concat(left, right):
    if not left:
        result = list(right)
    elif not right:
        result = list(left)
    else:
        result = list(left)
        first_charset, first_count = right[0]
        rest = right
        if result[-1][0] == first_charset:
            result[-1] = (first_charset, result[-1][1] + first_count)
            rest = right[1:]
        result.extend(rest)
    if len(result) > _FIXED_PROFILE_MAX_RUNS:
        return None
    return tuple(result)


def _fixed_profile_repeat(profile, count: int):
    if count == 0 or not profile:
        return ()
    if len(profile) == 1:
        charset, width = profile[0]
        return ((charset, width * count),)
    boundary_merge = profile[0][0] == profile[-1][0]
    run_count = len(profile) * count - (count - 1 if boundary_merge else 0)
    if run_count > _FIXED_PROFILE_MAX_RUNS:
        return None
    result = ()
    for _index in range(count):
        result = _fixed_profile_concat(result, profile)
        if result is None:
            return None
    return result


def _fixed_charset_profile(metrics: _Metrics, node: Node):
    """Return a run-length character-set profile for a deterministic fixed-width node."""

    node = _unwrap_analysis_transparent(node)
    if isinstance(node, (LiteralNode, DotNode, CharClassNode)):
        charset = metrics.first(node)
        if charset.is_empty():
            return None
        return ((charset, 1),)
    if is_zero_width(node):
        return ()
    if isinstance(node, GroupNode):
        if node.kind in ("capture", "noncapture", "atomic"):
            return _fixed_charset_profile(metrics, node.child)
        return None
    if isinstance(node, ConcatNode):
        result = ()
        for child in node.items:
            part = _fixed_charset_profile(metrics, child)
            if part is None:
                return None
            result = _fixed_profile_concat(result, part)
            if result is None:
                return None
        return result
    if isinstance(node, RepeatNode):
        if node.min_count != node.max_count:
            return None
        part = _fixed_charset_profile(metrics, node.child)
        if part is None:
            return None
        return _fixed_profile_repeat(part, node.min_count)
    return None


def _fixed_profile_width(profile) -> int:
    return sum(count for _charset, count in profile)


def _fixed_profiles_overlap(left, right) -> bool:
    """Return whether two equal-width RLE profiles have a nonempty intersection."""

    if _fixed_profile_width(left) != _fixed_profile_width(right):
        return False
    left_index = 0
    right_index = 0
    left_remaining = 0
    right_remaining = 0
    left_charset = None
    right_charset = None
    while (
        (left_remaining > 0 or left_index < len(left))
        and (right_remaining > 0 or right_index < len(right))
    ):
        if not left_remaining:
            if left_index >= len(left):
                return False
            left_charset, left_remaining = left[left_index]
            left_index += 1
        if not right_remaining:
            if right_index >= len(right):
                return False
            right_charset, right_remaining = right[right_index]
            right_index += 1
        if not left_charset.overlaps(right_charset):
            return False
        consumed = min(left_remaining, right_remaining)
        left_remaining -= consumed
        right_remaining -= consumed
    return not (
        left_remaining
        or right_remaining
        or left_index < len(left)
        or right_index < len(right)
    )


def _optional_fixed_word_profile(metrics: _Metrics, alternation: AlternationNode):
    empty_count = 0
    word_profile = None
    for branch in alternation.branches:
        profile = _fixed_charset_profile(metrics, branch)
        if profile is None:
            return None
        if profile:
            if word_profile is not None:
                return None
            word_profile = profile
        else:
            empty_count += 1
    if empty_count != 1 or word_profile is None or len(alternation.branches) != 2:
        return None
    return word_profile


def _nullable_consuming_runs(metrics: _Metrics, sequence, start: int = 0, end: Optional[int] = None):
    if end is None:
        end = len(sequence)
    runs = []
    run = []

    def finish_run():
        if run:
            runs.append(tuple(run))

    for position in range(start, end):
        item = sequence[position]
        if is_zero_width(item):
            continue
        if not metrics.nullable(item):
            finish_run()
            run = []
            continue
        if _can_consume(metrics, item):
            run.append(position)
    finish_run()
    return runs


def _optional_fixed_word_run_profiles(metrics: _Metrics, sequence, run, alternation_positions):
    profiles = []
    for position in run:
        if position not in alternation_positions:
            return None
        alternation = _transparent_alternation_child(sequence[position])
        if alternation is None:
            return None
        profile = _optional_fixed_word_profile(metrics, alternation)
        if profile is None:
            return None
        profiles.append(profile)
    return tuple(profiles)


def _fixed_width_optional_profiles_unique(profiles) -> bool:
    widths = {_fixed_profile_width(profile) for profile in profiles}
    if len(widths) != 1:
        return False
    pair_checks = 0
    for left in range(len(profiles)):
        for right in range(left + 1, len(profiles)):
            pair_checks += 1
            if pair_checks > _FIXED_OPTIONAL_WORD_MAX_PAIR_CHECKS:
                return False
            if _fixed_profiles_overlap(profiles[left], profiles[right]):
                return False
    return True


def _fixed_width_optional_run_unique(metrics: _Metrics, sequence, run, alternation_positions) -> bool:
    profiles = _optional_fixed_word_run_profiles(metrics, sequence, run, alternation_positions)
    if profiles is None:
        return False
    return _fixed_width_optional_profiles_unique(profiles)


def _fixed_width_core_unique(metrics: _Metrics, sequence, start: int, end: int, alternation_positions) -> bool:
    runs = _nullable_consuming_runs(metrics, sequence, start, end)
    if len(runs) != 1:
        return False
    nullable_positions = runs[0]
    variable_positions = set(nullable_positions)
    if not _fixed_width_optional_run_unique(metrics, sequence, nullable_positions, alternation_positions):
        return False

    for index in range(start, end):
        item = sequence[index]
        if is_zero_width(item) or index in variable_positions:
            continue
        if _fixed_charset_profile(metrics, item) is None:
            return False
    return True


def _fixed_edge_alphabet(metrics: _Metrics, node: Node) -> Optional[CharSet]:
    if not _is_deterministic_fixed_node(node) or not _fixed_node_viable(metrics, node):
        return None
    width = metrics.exact_width(node)
    if width is None or width < 1:
        return None
    alphabet = metrics.alphabet(node)
    if alphabet.is_empty():
        return None
    return alphabet


def _sequence_overlaps(metrics: _Metrics, sequence, start: int, end: int, charset: CharSet, budget: _SeparatorWorkBudget) -> bool:
    for index in range(start, end):
        if not budget.charge():
            return True
        if is_zero_width(sequence[index]) or not _can_consume(metrics, sequence[index]):
            continue
        if charset.overlaps(metrics.alphabet(sequence[index])):
            return True
    return False


def _fixed_edge_separator_split(metrics: _Metrics, sequence, budget: _SeparatorWorkBudget) -> Tuple[int, int]:
    """Exclude deterministic fixed-width affixes that cannot overlap the core."""

    start = 0
    end = len(sequence)
    for _strip in range(_GLU_MAX_POSITIONS):
        changed = False
        if end - start >= 2:
            if not budget.charge():
                return start, end
            trailing = _fixed_edge_alphabet(metrics, sequence[end - 1])
            if trailing is not None and not _sequence_overlaps(metrics, sequence, start, end - 1, trailing, budget):
                end -= 1
                changed = True
        if end - start >= 2:
            if not budget.charge():
                return start, end
            leading = _fixed_edge_alphabet(metrics, sequence[start])
            if leading is not None and not _sequence_overlaps(metrics, sequence, start + 1, end, leading, budget):
                start += 1
                changed = True
        if not changed:
            break
    return start, end


def _sequence_first(metrics: _Metrics, sequence, start: int, end: int) -> CharSet:
    result = CharSet.empty()
    for index in range(start, end):
        item = sequence[index]
        result = result.union(metrics.first(item))
        if not metrics.nullable(item):
            break
    return result


def _compile_glu_indexed_sequence(metrics: _Metrics, sequence, start: int, end: int):
    budget = _GluBudget()
    result = _glu_zero()
    owners = {}
    for index in range(start, end):
        fragment = _compile_glu(sequence[index], metrics, budget)
        if fragment.unsupported:
            return None, {}
        for position in fragment.chars:
            owners[position] = index
        result = _glu_concat(result, fragment)
    return result, owners


def _position_charsets_may_overlap(charsets) -> bool:
    """Conservative event-sweep test for overlap between distinct positions."""

    values = list(charsets.values())
    if len(values) < 2:
        return False
    events = []
    for charset in values:
        for start, end in charset.ranges:
            events.append((start, 1))
            events.append((end + 1, -1))
            if len(events) > _BRANCH_FIRST_MAX_EVENTS:
                return True
    events.sort()
    coverage = 0
    index = 0
    while index < len(events):
        position = events[index][0]
        delta = 0
        while index < len(events) and events[index][0] == position:
            delta += events[index][1]
            index += 1
        coverage += delta
        if position <= UNICODE_MAX and coverage >= 2:
            return True
    return False


def _glu_targeted_cross_scan(fragment, owners, interesting_owners, nullable_owners):
    """Search once for positional ambiguity involving a chosen owner.

    The product state carries whether the two parse paths have already consumed
    the same input character at positions owned by different sequence items,
    with at least one position in interesting_owners. Carrying that bit across
    later reconvergence keeps a witness valid when both paths rejoin on a
    shared mandatory suffix. The search remains bounded by the same product
    step cap as the ordinary oracle.
    """

    if fragment.unsupported:
        return None, None, ()
    if not fragment.viable:
        return None, None, ()

    ambiguous = fragment.empty_choice or fragment.empty_paths >= 2
    if not fragment.chars:
        return ambiguous, False, ()
    if not _position_charsets_may_overlap(fragment.chars):
        return ambiguous, False, ()

    def moves(state):
        if state is None:
            return fragment.first
        return fragment.follow.get(state, set())

    def accepting(state):
        if state is None:
            return fragment.nullable
        return state in fragment.last

    overlap_cache = {}

    def compatible(left, right):
        key = (left, right)
        if key not in overlap_cache:
            overlap_cache[key] = fragment.chars[left].overlaps(fragment.chars[right])
        return overlap_cache[key]

    interesting_pairs = set()
    witnesses = {}
    seen = set()
    stack = [(None, None, False, False)]
    steps = 0
    targeted = False
    while stack:
        left_state, right_state, diverged, targeted_divergence = stack.pop()
        key = (left_state, right_state, diverged, targeted_divergence)
        if key in seen:
            continue
        seen.add(key)
        if diverged and accepting(left_state) and accepting(right_state):
            ambiguous = True
            if targeted_divergence:
                targeted = True
                witness = witnesses.get(key)
                if witness is not None:
                    left_position, right_position = witness
                    left_owner = owners.get(left_position)
                    right_owner = owners.get(right_position)
                    if left_owner is not None and right_owner is not None:
                        interesting_pairs.add((min(left_owner, right_owner), max(left_owner, right_owner)))
                        return True, True, tuple(sorted(interesting_pairs))

        for left_next in moves(left_state):
            for right_next in moves(right_state):
                steps += 1
                if steps > _GLU_MAX_PRODUCT_STEPS:
                    return (
                        True if ambiguous else None,
                        True if targeted else None,
                        tuple(sorted(interesting_pairs)),
                    )
                if not compatible(left_next, right_next):
                    continue
                position_divergence = left_next != right_next
                next_diverged = diverged or position_divergence
                new_targeted_divergence = (
                    position_divergence
                    and owners.get(left_next) != owners.get(right_next)
                    and owners.get(left_next) in nullable_owners
                    and owners.get(right_next) in nullable_owners
                    and (
                        owners.get(left_next) in interesting_owners
                        or owners.get(right_next) in interesting_owners
                    )
                )
                next_targeted = targeted_divergence or new_targeted_divergence
                next_key = (left_next, right_next, next_diverged, next_targeted)
                if next_key in seen:
                    continue
                if next_targeted:
                    if new_targeted_divergence:
                        witness = (left_next, right_next)
                    else:
                        witness = witnesses.get(key)
                    if witness is not None and next_key not in witnesses:
                        witnesses[next_key] = witness
                stack.append(next_key)
    return ambiguous, targeted, tuple(sorted(interesting_pairs))


_SIMPLE_CORE_MAX_SEGMENTS = 64


def _simple_core_positions(metrics: _Metrics, sequence, start: int, end: int, budget: _SeparatorWorkBudget):
    positions = []
    for index in range(start, end):
        if not budget.charge():
            return None
        item = sequence[index]
        if isinstance(item, AnchorNode):
            continue
        if is_zero_width(item) or not _can_consume(metrics, item):
            return None
        positions.append(index)
    return tuple(positions)


def _simple_repeat_core_unique(metrics: _Metrics, item: Node) -> bool:
    item = _unwrap_analysis_transparent(item)
    if not isinstance(item, RepeatNode):
        return False
    child_width = metrics.exact_width(item.child)
    return (
        child_width is not None
        and child_width >= 1
        and _is_deterministic_fixed_node(item.child)
    )


def _simple_core_unique(metrics: _Metrics, sequence, start: int, end: int, budget: _SeparatorWorkBudget) -> bool:
    """Prove uniqueness when deterministic separators fix every field boundary.

    A nonzero exact-width child also fixes the iteration count of its repeat.
    A fixed-width separator may split a core only when its alphabet is disjoint
    from every other consuming item in the segment being proved.
    """

    memo = {}
    steps = 0

    def unique(segment_start: int, segment_end: int) -> bool:
        nonlocal steps
        key = (segment_start, segment_end)
        if key in memo:
            return memo[key]
        if steps >= _SIMPLE_CORE_MAX_SEGMENTS:
            return False
        if not budget.charge():
            return False
        steps += 1

        positions = _simple_core_positions(metrics, sequence, segment_start, segment_end, budget)
        result = False
        if positions:
            items = [sequence[index] for index in positions]
            if all(_is_deterministic_fixed_node(item) for item in items):
                result = True
            elif len(items) == 1 and _simple_repeat_core_unique(metrics, items[0]):
                result = True
            else:
                for position_offset, separator_index in enumerate(positions):
                    if position_offset == 0 or position_offset == len(positions) - 1:
                        continue
                    if not budget.charge():
                        return False
                    separator = _fixed_edge_alphabet(metrics, sequence[separator_index])
                    if separator is None:
                        continue
                    isolated = True
                    for other_index in positions:
                        if other_index == separator_index:
                            continue
                        if not budget.charge():
                            return False
                        if separator.overlaps(metrics.alphabet(sequence[other_index])):
                            isolated = False
                            break
                    if not isolated:
                        continue
                    if unique(segment_start, separator_index) and unique(separator_index + 1, segment_end):
                        result = True
                        break

        memo[key] = result
        return result

    return unique(start, end)


def _scan_iteration_body(metrics: _Metrics, sequence, interesting_owners, nullable_owners, budget=None) -> _IterationBodyScan:
    if budget is None:
        budget = _SeparatorWorkBudget()
    core_start, core_end = _fixed_edge_separator_split(metrics, sequence, budget)
    if budget.exhausted:
        return _IterationBodyScan(None, None, (), core_start, core_end, budget_exhausted=True)
    if not _sequence_language_viable(metrics, sequence, core_start, core_end):
        return _IterationBodyScan(None, None, (), core_start, core_end, nonviable=True)

    simple_unique = _simple_core_unique(metrics, sequence, core_start, core_end, budget)
    if budget.exhausted:
        return _IterationBodyScan(None, None, (), core_start, core_end, budget_exhausted=True)
    if simple_unique or _fixed_width_core_unique(metrics, sequence, core_start, core_end, interesting_owners):
        return _IterationBodyScan(False, False, (), core_start, core_end)

    fragment, owners = _compile_glu_indexed_sequence(metrics, sequence, core_start, core_end)
    if fragment is None:
        return _IterationBodyScan(None, None, (), core_start, core_end)
    if not fragment.viable:
        return _IterationBodyScan(None, None, (), core_start, core_end, nonviable=True)
    ambiguity, cross_ambiguity, owner_pairs = _glu_targeted_cross_scan(fragment, owners, interesting_owners, nullable_owners)
    return _IterationBodyScan(ambiguity, cross_ambiguity, owner_pairs, core_start, core_end)


@dataclass(frozen=True)
class _BranchOverlapScan:
    overlap: Optional[Tuple[int, int, bool]]
    same_overlap: bool
    truncated: bool


def _branch_first_pair_scan(first_sets, same_overlap: bool) -> _BranchOverlapScan:
    checks = 0
    for left in range(len(first_sets)):
        for right in range(left + 1, len(first_sets)):
            checks += 1
            if checks > _BRANCH_FIRST_MAX_PAIR_CHECKS:
                return _BranchOverlapScan(None, same_overlap, True)
            if first_sets[left].overlaps(first_sets[right]):
                return _BranchOverlapScan((left, right, first_sets[left] == first_sets[right]), same_overlap, False)
    return _BranchOverlapScan(None, same_overlap, False)


def _branch_first_overlap_scan(metrics: _Metrics, branches) -> _BranchOverlapScan:
    first_sets = [metrics.first(branch) for branch in branches]
    same_overlap = False
    seen_sets = set()
    for charset in first_sets:
        if charset.is_empty():
            continue
        if charset in seen_sets:
            same_overlap = True
            break
        seen_sets.add(charset)

    events = []
    for charset in first_sets:
        for start, end in charset.ranges:
            events.append((start, 1))
            events.append((end + 1, -1))
            if len(events) > _BRANCH_FIRST_MAX_EVENTS:
                return _branch_first_pair_scan(first_sets, same_overlap)
    events.sort()

    coverage = 0
    overlap_point = None
    index = 0
    while index < len(events):
        position = events[index][0]
        delta = 0
        while index < len(events) and events[index][0] == position:
            delta += events[index][1]
            index += 1
        coverage += delta
        if position <= UNICODE_MAX and coverage >= 2:
            overlap_point = position
            break
    if overlap_point is None:
        return _BranchOverlapScan(None, same_overlap, False)

    point_char = chr(overlap_point)
    matching = []
    for branch_index, charset in enumerate(first_sets):
        if charset.contains(point_char):
            matching.append(branch_index)
            if len(matching) == 2:
                break
    if len(matching) < 2:
        return _BranchOverlapScan(None, same_overlap, True)
    left, right = matching
    return _BranchOverlapScan((left, right, first_sets[left] == first_sets[right]), same_overlap, False)


def _can_consume(metrics: _Metrics, node: Node) -> bool:
    _minimum, maximum = metrics.width(node)
    return maximum is None or maximum > 0


_BRANCH_WORK_SAFE_LIMIT = 64


def _bounded_branch_power(base: int, count: int) -> int:
    if base <= 1 or count == 0:
        return 1
    result = 1
    for _index in range(count):
        result *= base
        if result > _BRANCH_WORK_SAFE_LIMIT:
            return _BRANCH_WORK_SAFE_LIMIT + 1
    return result


def _iteration_branch_work(node: Node, cache=None) -> int:
    limit = _BRANCH_WORK_SAFE_LIMIT + 1
    if cache is None:
        cache = {}

    def visit(current: Node) -> int:
        key = id(current)
        if key in cache:
            return cache[key]
        if isinstance(current, AlternationNode):
            total = 0
            for branch in current.branches:
                total = min(limit, total + visit(branch))
        elif isinstance(current, ConcatNode):
            total = 1
            for child in current.items:
                total = min(limit, total * visit(child))
        elif isinstance(current, GroupNode):
            total = visit(current.child)
        elif isinstance(current, ConditionalNode):
            total = visit(current.yes)
            if current.no is not None:
                total = min(limit, total + visit(current.no))
        elif isinstance(current, RepeatNode):
            child_work = visit(current.child)
            if current.max_count == 0:
                total = 1
            elif current.max_count is None:
                total = limit
            else:
                copy_work = _bounded_branch_power(child_work, current.max_count)
                count_choices = current.max_count - current.min_count + 1
                total = min(limit, copy_work * count_choices)
        else:
            total = 1
        cache[key] = total
        return total

    return visit(node)


def _is_significant_alternation_repeat(node: RepeatNode, metrics: _Metrics) -> bool:
    """Return whether alternation branching can grow with the input shape.

    Possessive repetition does not yield its iteration boundary back to the
    backtracker. An exact count is exempt only when the estimated branch
    combinations stay inside the small fixed work budget after including every
    enclosing repeat whose retries can reopen those choices. Atomic groups and
    possessive repeats are barriers to that ancestor walk.
    """

    if node.possessive:
        return False
    if node.max_count is None or node.max_count != node.min_count:
        return True
    branch_work = _iteration_branch_work(node.child, metrics._branch_work_cache)
    total_work = _bounded_branch_power(branch_work, node.max_count)
    current = metrics.parent.get(id(node))
    while current is not None:
        if isinstance(current, GroupNode) and current.kind == "atomic":
            break
        if isinstance(current, RepeatNode):
            if current.possessive:
                break
            total_work = max(
                total_work,
                _iteration_branch_work(current, metrics._branch_work_cache),
            )
            if total_work > _BRANCH_WORK_SAFE_LIMIT:
                return True
        current = metrics.parent.get(id(current))
    return total_work > _BRANCH_WORK_SAFE_LIMIT


@dataclass(frozen=True)
class _TerminalSeparatorScan:
    """Precomputed terminal guard result; only the final consuming item can qualify."""

    separator_index: Optional[int]

    def guards(self, position: int) -> bool:
        return self.separator_index is not None and position < self.separator_index


def _terminal_separator_scan(metrics: _Metrics, sequence, prefix: CharSet) -> _TerminalSeparatorScan:
    last_consuming = None
    for index in range(len(sequence) - 1, -1, -1):
        item = sequence[index]
        if not is_zero_width(item) and _can_consume(metrics, item):
            last_consuming = index
            break
    if last_consuming is None:
        return _TerminalSeparatorScan(None)

    separator_item = sequence[last_consuming]
    width = metrics.exact_width(separator_item)
    if width is None or width < 1:
        return _TerminalSeparatorScan(None)
    separator = metrics.alphabet(separator_item)
    if separator.is_empty() or separator.overlaps(prefix):
        return _TerminalSeparatorScan(None)

    for index in range(last_consuming - 1, -1, -1):
        item = sequence[index]
        if is_zero_width(item) or not _can_consume(metrics, item):
            continue
        if separator.overlaps(metrics.alphabet(item)):
            return _TerminalSeparatorScan(None)
    return _TerminalSeparatorScan(last_consuming)


def _terminal_separator_guard(scan: _TerminalSeparatorScan, position: int) -> bool:
    return scan.guards(position)


@dataclass(frozen=True)
class _LeadingSeparatorScan:
    """Precomputed leading guard result; only the first consuming item can qualify."""

    separator_index: Optional[int]

    def guards(self, position: int) -> bool:
        return self.separator_index is not None and position > self.separator_index


def _leading_separator_scan(metrics: _Metrics, sequence) -> _LeadingSeparatorScan:
    first_consuming = None
    for index, item in enumerate(sequence):
        if not is_zero_width(item) and _can_consume(metrics, item):
            first_consuming = index
            break
    if first_consuming is None:
        return _LeadingSeparatorScan(None)

    separator_item = sequence[first_consuming]
    width = metrics.exact_width(separator_item)
    if width is None or width < 1:
        return _LeadingSeparatorScan(None)
    separator = metrics.alphabet(separator_item)
    if separator.is_empty():
        return _LeadingSeparatorScan(None)

    for index in range(first_consuming + 1, len(sequence)):
        item = sequence[index]
        if is_zero_width(item) or not _can_consume(metrics, item):
            continue
        if separator.overlaps(metrics.alphabet(item)):
            return _LeadingSeparatorScan(None)
    return _LeadingSeparatorScan(first_consuming)


def _leading_separator_guard(scan: _LeadingSeparatorScan, position: int) -> bool:
    return scan.guards(position)


@dataclass(frozen=True)
class _FactoredAlternationCandidate:
    position: int
    alternation: AlternationNode
    intra_overlap: bool
    boundary_overlap: bool
    cross_site_overlap: bool
    cross_site_unknown: bool
    severity: str
    message: str


def _nullable_run_positions(metrics: _Metrics, sequence, alternation_positions):
    interesting = set()
    nullable_positions = set()
    for run in _nullable_consuming_runs(metrics, sequence):
        nullable_positions.update(run)
        interesting.update(position for position in run if position in alternation_positions)
    return interesting, nullable_positions


def _cached_iteration_body_scan(metrics: _Metrics, node: Node, sequence) -> _IterationBodyScan:
    key = id(node)
    if key not in metrics._iteration_body_scan_cache:
        alternation_positions = {
            position for position, item in enumerate(sequence)
            if _transparent_alternation_child(item) is not None
        }
        interesting, nullable_positions = _nullable_run_positions(metrics, sequence, alternation_positions)
        if key not in metrics._iteration_body_scan_budgets:
            metrics._iteration_body_scan_budgets[key] = _SeparatorWorkBudget()
        budget = metrics._iteration_body_scan_budgets[key]
        metrics._iteration_body_scan_cache[key] = _scan_iteration_body(
            metrics,
            sequence,
            interesting,
            nullable_positions,
            budget=budget,
        )
    return metrics._iteration_body_scan_cache[key]


def _cross_site_alternation_positions(metrics: _Metrics, sequence, alternation_positions, outer_child: Node):
    interesting, nullable_positions = _nullable_run_positions(metrics, sequence, alternation_positions)
    if not alternation_positions or not interesting:
        return set(), set(), None

    scan = _cached_iteration_body_scan(metrics, outer_child, sequence)
    if scan.cross_ambiguity is None:
        return set(), interesting, scan
    if scan.cross_ambiguity is False:
        return set(), set(), scan

    marked = set()
    for left, right in scan.owner_pairs:
        if left in alternation_positions:
            marked.add(left)
        elif right in alternation_positions:
            marked.add(right)
    if not marked:
        marked = interesting
    return marked, set(), scan


def _factored_alternation_candidates(metrics: _Metrics, sequence, outer_child: Node):
    alternations = {}
    for position, item in enumerate(sequence):
        alternation = _transparent_alternation_child(item)
        if alternation is not None:
            alternations[position] = alternation
    cross_site_positions, cross_site_unknown_positions, body_scan = _cross_site_alternation_positions(metrics, sequence, set(alternations), outer_child)

    candidates = []
    for position, alternation in alternations.items():
        branches = alternation.branches
        nullable_count = sum(1 for branch in branches if metrics.nullable(branch))
        scan = _branch_first_overlap_scan(metrics, branches)
        intra_overlap = (
            scan.overlap is not None
            or scan.same_overlap
            or scan.truncated
            or nullable_count >= 2
        )
        boundary_overlap = bool(nullable_count)
        cross_site_overlap = position in cross_site_positions
        cross_site_unknown = position in cross_site_unknown_positions
        if not intra_overlap and not boundary_overlap and not cross_site_overlap and not cross_site_unknown:
            continue

        severity = "critical" if nullable_count or scan.same_overlap or cross_site_overlap else "high"
        if cross_site_unknown and nullable_count < 2 and not scan.same_overlap:
            severity = "high"
        if cross_site_overlap:
            message = "Adjacent nullable sites in a quantified concatenation can consume the same text at more than one position inside every iteration"
        elif cross_site_unknown:
            message = "Whether adjacent nullable sites in a quantified concatenation can share text could not be decided within the analysis budget"
        elif scan.overlap is not None:
            left, right, _same = scan.overlap
            message = "Branches %d and %d of a nested alternation in a quantified concatenation can start with the same characters" % (left + 1, right + 1)
        elif scan.truncated:
            message = "Branches of a nested alternation in a quantified concatenation could not be proven disjoint within the analysis budget"
        elif nullable_count >= 2:
            message = "Multiple nullable branches of a nested alternation in a quantified concatenation can be retried inside every iteration"
        else:
            message = "A nested optional alternation in a quantified concatenation can blur the next iteration boundary"
        candidates.append(_FactoredAlternationCandidate(
            position,
            alternation,
            intra_overlap,
            boundary_overlap,
            cross_site_overlap,
            cross_site_unknown,
            severity,
            message,
        ))
    return candidates, body_scan


def _detect_factored_alternation(repeat: RepeatNode, metrics: _Metrics, findings) -> None:
    if not _is_significant_alternation_repeat(repeat, metrics):
        return
    sequence = _flatten_concat(repeat.child)
    if len(sequence) < 2:
        return
    iteration_start = metrics.first(repeat.child)
    if iteration_start.is_empty():
        return
    candidates, body_scan = _factored_alternation_candidates(metrics, sequence, repeat.child)
    if not candidates:
        return
    if body_scan is None:
        body_scan = _cached_iteration_body_scan(metrics, repeat.child, sequence)
    core_start = body_scan.core_start
    core_end = body_scan.core_end
    core_iteration_start = _sequence_first(metrics, sequence, core_start, core_end)
    boundary_only_candidates = [
        candidate for candidate in candidates
        if (
            not candidate.intra_overlap
            and not candidate.cross_site_overlap
            and not candidate.cross_site_unknown
            and candidate.boundary_overlap
        )
    ]
    terminal_scan = None
    leading_scan = None
    body_ambiguity_proven = body_scan is not None and body_scan.ambiguity is True
    body_uniqueness_proven = (
        body_scan is not None
        and body_scan.ambiguity is False
        and not body_scan.nonviable
        and not body_scan.budget_exhausted
    )
    if body_uniqueness_proven and len(boundary_only_candidates) == len(candidates):
        terminal_scan = _terminal_separator_scan(metrics, sequence, core_iteration_start)
        leading_scan = _leading_separator_scan(metrics, sequence)
        if all(
            _terminal_separator_guard(terminal_scan, candidate.position)
            or _leading_separator_guard(leading_scan, candidate.position)
            for candidate in boundary_only_candidates
        ):
            return

    if body_ambiguity_proven:
        ambiguity = True
    elif body_scan is not None and (body_scan.nonviable or body_scan.budget_exhausted):
        ambiguity = None
    else:
        ambiguity = _glu_repeat_ambiguity(repeat, metrics)

    for candidate in candidates:
        if ambiguity is False:
            continue
        if (
            ambiguity is None
            and body_uniqueness_proven
            and not candidate.intra_overlap
            and not candidate.cross_site_overlap
            and not candidate.cross_site_unknown
            and candidate.boundary_overlap
        ):
            if terminal_scan is None:
                terminal_scan = _terminal_separator_scan(metrics, sequence, core_iteration_start)
                leading_scan = _leading_separator_scan(metrics, sequence)
            if (
                _terminal_separator_guard(terminal_scan, candidate.position)
                or _leading_separator_guard(leading_scan, candidate.position)
            ):
                continue

        findings.append(Finding(
            "REDOS_OVERLAPPING_ALTERNATION",
            candidate.severity,
            candidate.message,
            candidate.alternation.span,
            "Remove the optional or overlapping suffix, or terminate every iteration with a disjoint separator",
        ))


def _flat_branches(alternation: AlternationNode):
    """Return the branches with directly nested alternations opened up."""

    output = []
    pending = list(reversed(alternation.branches))
    while pending:
        branch = pending.pop()
        nested = _transparent_alternation_child(branch)
        if nested is None:
            output.append(branch)
        else:
            pending.extend(reversed(nested.branches))
    return output


def _detect_nested_branch_alternation(repeat: RepeatNode, alternation: AlternationNode, metrics: _Metrics, findings) -> None:
    """Check alternations inside the branches, such as (?:b|(?:a|aa))*.

    The outer first sets are disjoint here, but a choice inside one branch can
    still split the same input in many ways.
    """

    if not any(isinstance(item, AlternationNode) for branch in alternation.branches for item in iter_nodes(branch)):
        return
    ambiguous = _glu_repeat_ambiguity(repeat, metrics)
    if ambiguous is None:
        # The exact check cannot model the pattern (size, lookarounds, anchors),
        # so every choice inside it is judged by its first letters.
        nested = [item for branch in alternation.branches for item in iter_nodes(branch) if isinstance(item, AlternationNode)]
        for choice in [alternation] + nested:
            scan = _branch_first_overlap_scan(metrics, _flat_branches(choice))
            if scan.overlap is not None or scan.truncated:
                ambiguous = True
                break
    if ambiguous:
        findings.append(Finding(
            "REDOS_OVERLAPPING_ALTERNATION",
            "critical",
            "An alternation inside a branch of a quantified alternation can match the same text in more than one way",
            alternation.span,
            "Reorder or rewrite branches so their first character sets are disjoint, or factor the common prefix",
        ))


def _detect_overlapping_alternations(root: Node, metrics: _Metrics, findings) -> None:
    for node in iter_nodes(root):
        if not isinstance(node, RepeatNode) or not _is_multiple_repeat(node):
            continue
        if not _is_significant_alternation_repeat(node, metrics):
            continue
        alternation = _transparent_alternation_child(node.child)
        if alternation is None:
            _detect_factored_alternation(node, metrics, findings)
            continue
        branches = alternation.branches
        nullable_count = sum(1 for branch in branches if metrics.nullable(branch))
        if nullable_count:
            findings.append(Finding(
                "REDOS_OVERLAPPING_ALTERNATION",
                "critical",
                "A quantified alternation has an empty branch, so the engine can retry empty matches exponentially",
                alternation.span,
                "Remove the empty branch or move the optional behavior outside the repeated alternation",
            ))
            continue

        scan = _branch_first_overlap_scan(metrics, branches)
        if scan.overlap is None:
            if not scan.truncated:
                _detect_nested_branch_alternation(node, alternation, metrics, findings)
                continue
            findings.append(Finding(
                "REDOS_OVERLAPPING_ALTERNATION",
                "high",
                "Branches of a quantified alternation could not be proven disjoint within the analysis budget",
                alternation.span,
                "Reorder or rewrite branches so their first character sets are disjoint, or factor the common prefix",
            ))
            continue
        left, right, same = scan.overlap
        severity = "critical" if same else "high"
        findings.append(Finding(
            "REDOS_OVERLAPPING_ALTERNATION",
            severity,
            "Branches %d and %d of a quantified alternation can start with the same characters" % (left + 1, right + 1),
            alternation.span,
            "Reorder or rewrite branches so their first character sets are disjoint, or factor the common prefix",
        ))


def _detect_adjacent_quantifiers(root: Node, metrics: _Metrics, findings) -> None:
    reported = set()
    for node in iter_nodes(root):
        if not isinstance(node, ConcatNode):
            continue
        items = list(node.items)
        surface = [_surface_repeat(item) for item in items]

        choices = [_surface_repeats(item) for item in items]
        for index in range(len(items) - 1):
            pair = _overlapping_adjacent_pair(metrics, choices[index], choices[index + 1])
            if pair is None:
                continue
            left, right = pair
            key = ("direct", left.span, right.span)
            if key in reported:
                continue
            reported.add(key)
            severity = "high" if left.max_count is None and right.max_count is None else "medium"
            findings.append(Finding(
                "REDOS_OVERLAPPING_ADJACENT_QUANTIFIERS",
                severity,
                "Adjacent variable-length repetitions accept overlapping characters and can backtrack polynomially",
                (left.span[0], right.span[1]),
                "Insert a disjoint separator, make one boundary fixed-width, or combine the repeated character classes",
            ))

        repeat_indices = [index for index, repeat in enumerate(surface) if repeat is not None and repeat.max_count is None]
        if len(repeat_indices) < 2:
            continue
        offending_pair = None
        for position in range(len(repeat_indices) - 1):
            first_index = repeat_indices[position]
            first_repeat = surface[first_index]
            first_alphabet = _repeat_alphabet(metrics, first_repeat)
            gap_checked = first_index + 1
            # A disjoint repetition that can match empty, such as \d* in
            # [a-z]+\d*[a-z]+, does not separate the repetitions around it.
            for candidate_index in repeat_indices[position + 1:]:
                candidate = surface[candidate_index]
                candidate_alphabet = _repeat_alphabet(metrics, candidate)
                if not first_alphabet.overlaps(candidate_alphabet):
                    while gap_checked <= candidate_index and metrics.nullable(items[gap_checked]):
                        gap_checked += 1
                    if gap_checked <= candidate_index:
                        break
                    continue
                if candidate_index == first_index + 1:
                    break
                if _mandatory_separator_between(metrics, items, first_index + 1, candidate_index, first_alphabet, candidate_alphabet):
                    break
                offending_pair = (first_repeat, candidate)
                break
            if offending_pair is not None:
                break
        if offending_pair is None:
            continue
        first_repeat, second_repeat = offending_pair
        key = ("chain", first_repeat.span, second_repeat.span)
        if key in reported:
            continue
        reported.add(key)
        findings.append(Finding(
            "REDOS_OVERLAPPING_ADJACENT_QUANTIFIERS",
            "medium",
            "Multiple unbounded repetitions in one sequence are separated only by overlapping text",
            (first_repeat.span[0], second_repeat.span[1]),
            "Anchor the pattern, use disjoint separators, or replace broad wildcards with narrower bounded classes",
        ))


def _detect_leading_wildcard(root: Node, metrics: _Metrics, findings) -> None:
    sequence = _flatten_concat(root)
    index = 0
    while index < len(sequence) and isinstance(sequence[index], AnchorNode):
        index += 1
    if index >= len(sequence):
        return
    repeat = _surface_repeat(sequence[index])
    if repeat is None or repeat.max_count is not None:
        return
    child = _unwrap_analysis_transparent(repeat.child)
    broad = isinstance(child, DotNode)
    if not broad:
        alphabet = metrics.alphabet(repeat.child)
        broad = alphabet.size(cap=2048) > 2048
    if not broad:
        return
    remainder = sequence[index + 1:]
    complex_suffix = any(
        any(isinstance(descendant, (RepeatNode, AlternationNode, ConditionalNode)) or
            (isinstance(descendant, GroupNode) and descendant.kind in ("lookahead", "negative_lookahead", "lookbehind", "negative_lookbehind"))
            for descendant in iter_nodes(item))
        for item in remainder
    )
    if not complex_suffix:
        return
    findings.append(Finding(
        "REDOS_UNANCHORED_LEADING_WILDCARD",
        "low",
        "A leading broad wildcard can scan and backtrack across most non-matching input",
        repeat.span,
        "Anchor the pattern or replace the wildcard with a narrower bounded prefix",
    ))


def _detect_backreferences(root: Node, metrics: _Metrics, findings) -> None:
    for node in iter_nodes(root):
        if not isinstance(node, BackReferenceNode):
            continue
        inside_repeat = False
        parent = metrics.parent.get(id(node))
        while parent is not None:
            if isinstance(parent, RepeatNode):
                inside_repeat = True
                break
            parent = metrics.parent.get(id(parent))

        target = metrics.resolve_reference(node.ref)
        target_variable = False
        if target is not None:
            target_variable = any(
                isinstance(descendant, RepeatNode) and _is_variable_repeat(descendant)
                for descendant in iter_nodes(target.child)
            )

        if inside_repeat:
            severity = "critical"
            detail = "inside a repeated expression"
        elif target_variable:
            severity = "high"
            detail = "refers to a variable-length captured group"
        else:
            severity = "medium"
            detail = "forces backtracking matching semantics that are NP-complete in general"
        findings.append(Finding(
            "REDOS_BACKREFERENCE_QUANTIFIED",
            severity,
            "Backreference %s" % detail,
            node.span,
            "Replace the backreference with a deterministic comparison in application code",
        ))


def _detect_repetition_bounds(root: Node, policy: RegexPolicy, findings) -> None:
    for node in iter_nodes(root):
        if not isinstance(node, RepeatNode):
            continue
        if node.max_count is not None and node.max_count > policy.max_safe_repeat:
            findings.append(Finding(
                "REDOS_EXCESSIVE_REPETITION_BOUND",
                "high",
                "Upper repetition bound %d exceeds the safe analysis threshold %d" % (node.max_count, policy.max_safe_repeat),
                node.span,
                "Lower the bound or validate input length before matching",
            ))


def _detect_lookarounds(root: Node, metrics: _Metrics, findings) -> None:
    lookaround_kinds = ("lookahead", "negative_lookahead", "lookbehind", "negative_lookbehind")
    for node in iter_nodes(root):
        if not isinstance(node, GroupNode) or node.kind not in lookaround_kinds:
            continue
        parent = metrics.parent.get(id(node))
        quantifier_parent = parent
        while isinstance(quantifier_parent, GroupNode) and quantifier_parent.kind in ("capture", "noncapture"):
            quantifier_parent = metrics.parent.get(id(quantifier_parent))
        quantified = isinstance(quantifier_parent, RepeatNode) and _is_multiple_repeat(quantifier_parent)
        nested = any(
            isinstance(descendant, GroupNode) and descendant.kind in lookaround_kinds
            for descendant in iter_nodes(node.child)
        )
        if quantified:
            findings.append(Finding(
                "REDOS_COMPLEX_LOOKAROUND",
                "high",
                "A lookaround assertion is quantified, multiplying zero-width backtracking work",
                quantifier_parent.span if quantified else node.span,
                "Unroll the assertion or rewrite it as a consuming deterministic prefix",
            ))
        elif nested:
            findings.append(Finding(
                "REDOS_COMPLEX_LOOKAROUND",
                "high",
                "Nested lookaround assertions multiply backtracking states",
                node.span,
                "Flatten nested assertions or compute the predicate in application code",
            ))
        elif any(isinstance(descendant, RepeatNode) and descendant.max_count is None for descendant in iter_nodes(node.child)):
            findings.append(Finding(
                "REDOS_COMPLEX_LOOKAROUND",
                "low",
                "A lookaround contains an unbounded repetition",
                node.span,
                "Bound the repeated content inside the assertion",
            ))


def _max_depth(node: Node) -> int:
    children = node_children(node)
    if not children:
        return 1
    return 1 + max(_max_depth(child) for child in children)


def _expansion_factor(node: Node) -> int:
    def visit(current: Node) -> int:
        child_values = [visit(child) for child in node_children(current)]
        child_max = max(child_values) if child_values else 1
        if isinstance(current, RepeatNode) and current.max_count is not None and current.max_count > 1:
            return min(_INFINITY_CAP, max(current.max_count, current.max_count * child_max))
        return child_max

    return visit(node)


def _stats(root: Node, pattern: str) -> Dict[str, int]:
    nodes = list(iter_nodes(root))
    repeats = [node for node in nodes if isinstance(node, RepeatNode)]
    max_repeat = 0
    for repeat in repeats:
        if repeat.max_count is not None:
            max_repeat = max(max_repeat, repeat.max_count)
    return {
        "pattern_length": len(pattern),
        "node_count": len(nodes),
        "depth": _max_depth(root),
        "group_count": sum(1 for node in nodes if isinstance(node, GroupNode)),
        "alternation_count": sum(1 for node in nodes if isinstance(node, AlternationNode)),
        "quantifier_count": len(repeats),
        "backreference_count": sum(1 for node in nodes if isinstance(node, BackReferenceNode)),
        "max_repeat_bound": max_repeat,
        "expansion_factor": _expansion_factor(root),
    }


def _analysis_fingerprint(pattern: str, flags: int, policy: RegexPolicy) -> str:
    effective_flags = int(flags) | scan_plain_inline_flags(pattern, flags)
    if not effective_flags & re.ASCII:
        effective_flags |= re.UNICODE
    metadata = {"version": 1, "flags": effective_flags, "policy": asdict(policy)}
    digest = hashlib.sha256(json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("ascii"))
    digest.update(b"\0")
    # Preserve literal code points and whitespace: normalizing them could change
    # regex semantics. Chunk encoding also bounds temporary memory on rejected input.
    for start in range(0, len(pattern), 1024):
        digest.update(pattern[start:start + 1024].encode("utf-8", errors="surrogatepass"))
    return digest.hexdigest()


def _error_result(pattern: str, error: RegexPatternError, policy: RegexPolicy, fingerprint: str) -> AnalysisResult:
    position = error.position if error.position is not None else 0
    position = max(0, min(len(pattern), position))
    end = min(len(pattern), position + 1)
    severity = "critical"
    if error.code == "REDOS_EXCESSIVE_REPETITION_BOUND":
        severity = "high"
    finding = Finding(
        error.code,
        severity,
        str(error),
        (position, end),
        "Rewrite the pattern so it parses within the configured hard limits",
    )
    stats = MappingProxyType({
        "pattern_length": len(pattern),
        "node_count": 0,
        "depth": 0,
        "group_count": 0,
        "alternation_count": 0,
        "quantifier_count": 0,
        "backreference_count": 0,
        "max_repeat_bound": 0,
        "expansion_factor": 0,
    })
    return AnalysisResult(False, "critical", 100, (finding,), stats, "input that reaches the parser limit", fingerprint)


def _attack_hint(findings) -> Optional[str]:
    if not findings:
        return None
    priority = {
        "REDOS_STAR_HEIGHT_NESTED_QUANTIFIER": "a long run of one repeated character followed by a character outside the class",
        "REDOS_OVERLAPPING_ALTERNATION": "a long concatenation of strings accepted by overlapping branches followed by a rejection suffix",
        "REDOS_OVERLAPPING_ADJACENT_QUANTIFIERS": "a long run accepted by both adjacent repetitions followed by a rejection suffix",
        "REDOS_BACKREFERENCE_QUANTIFIED": "a long input whose duplicated fragments force backreference backtracking",
        "REDOS_COMPLEX_LOOKAROUND": "a long prefix that keeps the lookaround almost satisfied",
        "REDOS_UNANCHORED_LEADING_WILDCARD": "a long non-matching input without the expected suffix",
        "REDOS_EXCESSIVE_REPETITION_BOUND": "input near the excessive repetition bound",
    }
    for finding in findings:
        if finding.code in priority:
            return priority[finding.code]
    return "a long input chosen to maximize backtracking"


def analyze_regex(pattern: str, *, flags: int = 0, policy: Optional[RegexPolicy] = None) -> AnalysisResult:
    """Statically analyze a Python regex without executing it.

    The result is fail closed: parser errors and hard limit violations are
    represented as blocking findings rather than exceptions.
    """

    policy = policy or DEFAULT_POLICY
    if not isinstance(pattern, str):
        raise TypeError("pattern must be str")
    if not isinstance(flags, int):
        raise TypeError("flags must be int")

    fingerprint = _analysis_fingerprint(pattern, flags, policy)
    try:
        root = parse_regex(pattern, flags, policy=policy)
    except RegexPatternError as error:
        return _error_result(pattern, error, policy, fingerprint)

    metrics = _Metrics(root)
    findings = []
    _detect_nested_quantifiers(root, metrics, findings)
    _detect_overlapping_alternations(root, metrics, findings)
    _detect_adjacent_quantifiers(root, metrics, findings)
    _detect_leading_wildcard(root, metrics, findings)
    _detect_backreferences(root, metrics, findings)
    _detect_repetition_bounds(root, policy, findings)
    _detect_lookarounds(root, metrics, findings)

    stats_dict = _stats(root, pattern)
    if stats_dict["expansion_factor"] > policy.max_expansion_factor:
        findings.append(Finding(
            "REDOS_EXCESSIVE_REPETITION_BOUND",
            "high",
            "Nested bounded repetitions can expand by a factor of %d" % stats_dict["expansion_factor"],
            (0, len(pattern)),
            "Reduce nested numeric bounds or validate input length before matching",
        ))
        stats_dict["expansion_factor"] = stats_dict["expansion_factor"]

    deduplicated = []
    seen_findings = set()
    for finding in findings:
        key = (finding.code, finding.span)
        if key in seen_findings:
            continue
        seen_findings.add(key)
        deduplicated.append(finding)
    findings = deduplicated

    findings.sort(key=lambda item: (item.span[0], item.span[1], item.code))
    highest = 0
    for finding in findings:
        highest = max(highest, SEVERITY_ORDER[finding.severity])
    if not findings:
        risk_level = "safe"
        score = 0
    else:
        inverse = {value: key for key, value in SEVERITY_ORDER.items()}
        risk_level = inverse[highest]
        weights = {"low": 15, "medium": 40, "high": 75, "critical": 100}
        score = max(weights[finding.severity] for finding in findings)
        score = min(100, score + max(0, len(findings) - 1) * 3)

    blocking_order = SEVERITY_ORDER[policy.minimum_block_severity]
    safe = all(SEVERITY_ORDER[finding.severity] < blocking_order for finding in findings)
    stats = MappingProxyType(stats_dict)
    return AnalysisResult(safe, risk_level, score, tuple(findings), stats, _attack_hint(findings), fingerprint)
