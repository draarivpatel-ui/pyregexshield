# Changelog

## 1.1.2 - 2026-12-26

- `SafePattern.flags` and `repr()` now show the effective flags from `re.compile`, including global inline flags and implicit Unicode mode.
- Public regex methods and scanner functions now declare their result types and accepted text paths.
- Added `docs/CLI_JSON.md` with the check and scan JSON fields and examples.

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions for the published package.

## 1.1.0 - 2026-12-23

- Looked through nullable repetitions when comparing adjacent repeats and found overlapping repetitions inside groups.
- Sped up large character classes.

## 1.0.0 - 2026-11-26

Initial release.

- Static ReDoS analysis, regex AST inspection, safe compilation, Python source scanning, SARIF output, a command line interface, and type information.
