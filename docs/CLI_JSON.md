# CLI JSON reference

Read one JSON object from stdout. All fields listed for an object are present.
Only `attack_hint` can be null. Arrays can be empty. Match findings by code,
ignore unknown fields and allow new codes. Key order, wording, scores and the
number of findings can change as detection improves. Pin the CLI version if
you need identical reports. There is no schema version field.

## Check

| Field | JSON type | Meaning |
| --- | --- | --- |
| `pattern` | string | Original pattern |
| `safe` | boolean | Whether the chosen policy accepts the pattern |
| `risk_level` | string | Assessed risk, including `safe` |
| `score` | integer | Risk score |
| `attack_hint` | string or null | Optional explanation |
| `stats` | object | Pattern statistics below |
| `findings` | array | Check finding objects |

## Statistics

| Field | JSON type | Meaning |
| --- | --- | --- |
| `pattern_length` | integer | Number of characters |
| `node_count` | integer | Syntax tree nodes |
| `depth` | integer | Maximum tree depth |
| `group_count` | integer | Group nodes |
| `alternation_count` | integer | Alternation nodes |
| `quantifier_count` | integer | Repetition nodes |
| `backreference_count` | integer | Backreference nodes |
| `max_repeat_bound` | integer | Largest finite upper bound, or zero if absent |
| `expansion_factor` | integer | Estimated expansion from bounded repetition |

## Check finding

| Field | JSON type | Meaning |
| --- | --- | --- |
| `code` | string | Machine-readable identifier |
| `severity` | string | low, medium, high or critical |
| `message` | string | Explanation |
| `span` | array of two integers | Zero-based start and exclusive end in the pattern |
| `remediation` | string | Suggested change |

## Scan

| Field | JSON type | Meaning |
| --- | --- | --- |
| `summary` | object | Counts below |
| `findings` | array | Scan finding objects |
| `diagnostics` | array | Scanner diagnostic objects |

## Summary

| Field | JSON type | Meaning |
| --- | --- | --- |
| `files_scanned` | integer | Files analyzed |
| `files_skipped` | integer | Files skipped |
| `finding_count` | integer | Number of findings |
| `diagnostic_count` | integer | Number of diagnostics |

## Scan finding

| Field | JSON type | Meaning |
| --- | --- | --- |
| `filename` | string | Source path |
| `line` | integer | Starting line, one-based |
| `column` | integer | Starting column, zero-based |
| `end_line` | integer | Ending line, one-based |
| `end_column` | integer | Ending column, zero-based and exclusive |
| `function` | string | Called function |
| `pattern` | string | Resolved pattern |
| `flags` | integer | Regex flag bitmask |
| `code` | string | Finding identifier |
| `severity` | string | Finding severity |
| `message` | string | Explanation |
| `pattern_span` | array of two integers | Same offsets as a check finding's span |
| `remediation` | string | Suggested change |

## Diagnostic

| Field | JSON type | Meaning |
| --- | --- | --- |
| `filename` | string | Affected path |
| `line` | integer | One-based source line |
| `column` | integer | Zero-based source column |
| `code` | string | Scanner diagnostic identifier |
| `message` | string | Explanation of a scanning problem |

## Examples

With default settings, `pyregexshield check '^[a-z]+$' --json` returns
`"safe": true` and no findings. Running `pyregexshield check '(a+)+' --json`
returns `"safe": false` and a `REDOS_STAR_HEIGHT_NESTED_QUANTIFIER` finding.

In a fresh directory, put these two lines in `rule.py` and the single line
`if :` in `broken.py` to illustrate incomplete coverage.

```python
import re
re.compile("(a+)+")
```

Run `pyregexshield scan . --format json`. The finding points to line 2 of
`rule.py`. The `SCAN_PYTHON_SYNTAX_ERROR` diagnostic identifies `broken.py`.
The summary counts one scanned file, one skipped file, one finding and one
diagnostic. Check diagnostics even when the findings array is empty.
