"""Run with mypy --strict on Python 3.11 or later."""

import re
from typing import Any, Iterator, Mapping, Optional, assert_type

from pyregexshield import (
    AnalysisResult,
    Finding,
    SafePattern,
    UnsafeRegexError,
    safe_compile,
    safe_findall,
    safe_fullmatch,
    safe_match,
    safe_search,
    safe_sub,
)

compiled = assert_type(safe_compile("word"), SafePattern)
assert_type(compiled.match("word"), Optional[re.Match[str]])
assert_type(compiled.search("word"), Optional[re.Match[str]])
assert_type(compiled.fullmatch("word"), Optional[re.Match[str]])
assert_type(compiled.finditer("word"), Iterator[re.Match[str]])
assert_type(compiled.findall("word"), list[Any])
assert_type(compiled.split("word"), list[Any])
" ".join(compiled.findall("word"))
for key, value in safe_findall(r"(\w)=(\w)", "a=1"):
    print(key, value)
assert_type(compiled.sub("x", "word"), str)
assert_type(compiled.subn(lambda m: m.group(), "word"), tuple[str, int])
assert_type(compiled.groupindex, Mapping[str, int])
assert_type(safe_match("word", "word"), Optional[re.Match[str]])
assert_type(safe_search("word", "word"), Optional[re.Match[str]])
assert_type(safe_fullmatch("word", "word"), Optional[re.Match[str]])
assert_type(safe_findall("word", "word"), list[Any])
assert_type(safe_sub("word", "x", "word"), str)

error = UnsafeRegexError("unsafe", compiled.result)
assert_type(error.result, AnalysisResult)
assert_type(error.findings, tuple[Finding, ...])
