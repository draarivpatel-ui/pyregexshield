"""Run with mypy --strict on Python 3.11 or later."""

from pathlib import Path
from typing import TYPE_CHECKING, assert_type

from pyregexshield import ScanReport, scan_directory, scan_python_file

if TYPE_CHECKING:
    assert_type(scan_directory(Path(".")), ScanReport)
    assert_type(scan_python_file("example.py"), ScanReport)
    # Paths must be strings or text path-like objects.
    scan_directory(1)  # type: ignore[arg-type]
    scan_python_file(1)  # type: ignore[arg-type]
