"""Standard-library checks for the SARIF structure emitted by ScanReport (#3).

This validates the emitter's supported SARIF subset, not the entire SARIF schema.
"""

import copy
import json
from pathlib import Path, PureWindowsPath
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote, unquote, urlsplit

from pyregexshield.scanner import ScanReport, SourceFinding, scan_python_source


LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def require_keys(value, keys):
    assert isinstance(value, dict), "expected an object"
    assert set(keys).issubset(value), "missing required keys: %s" % (set(keys) - set(value))


def validate_uri(uri):
    assert isinstance(uri, str) and uri, "artifact URI must be a non-empty string"
    parts = urlsplit(uri)
    assert not (parts.scheme or parts.netloc or parts.query or parts.fragment), "artifact URI must be relative"
    decoded = unquote(uri)
    assert not decoded.startswith("/"), "artifact URI must not be absolute"
    assert not PureWindowsPath(decoded).is_absolute(), "artifact URI must not contain an absolute Windows path"
    assert quote(decoded, safe="/") == uri, "artifact URI must be canonically percent encoded"


def validate_sarif(document):
    require_keys(document, ("$schema", "version", "runs"))
    assert document["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert document["version"] == "2.1.0"
    assert isinstance(document["runs"], list) and len(document["runs"]) == 1
    run = document["runs"][0]
    require_keys(run, ("columnKind", "tool", "artifacts", "results"))
    assert run["columnKind"] == "unicodeCodePoints"
    require_keys(run["tool"], ("driver",))
    driver = run["tool"]["driver"]
    require_keys(driver, ("name", "version", "informationUri", "rules"))
    assert driver["name"] == "pyregexshield"
    assert isinstance(driver["version"], str) and driver["version"]
    assert driver["informationUri"] == "https://github.com/draarivpatel-ui/pyregexshield"
    assert isinstance(driver["rules"], list)
    rules = {}
    for rule in driver["rules"]:
        require_keys(rule, ("id", "name", "shortDescription", "fullDescription", "defaultConfiguration", "properties"))
        assert isinstance(rule["id"], str) and rule["id"] and rule["id"] not in rules
        assert isinstance(rule["name"], str) and rule["name"]
        for key in ("shortDescription", "fullDescription"):
            require_keys(rule[key], ("text",))
            assert isinstance(rule[key]["text"], str) and rule[key]["text"]
        require_keys(rule["properties"], ("severity",))
        require_keys(rule["defaultConfiguration"], ("level",))
        assert rule["properties"]["severity"] in LEVELS
        assert rule["defaultConfiguration"]["level"] == LEVELS[rule["properties"]["severity"]]
        rules[rule["id"]] = rule
    assert isinstance(run["artifacts"], list)
    artifacts = set()
    for artifact in run["artifacts"]:
        require_keys(artifact, ("location",))
        require_keys(artifact["location"], ("uri",))
        uri = artifact["location"]["uri"]
        validate_uri(uri)
        assert uri not in artifacts, "duplicate artifact"
        artifacts.add(uri)
    assert isinstance(run["results"], list)
    for result in run["results"]:
        require_keys(result, ("ruleId", "level", "message", "locations", "partialFingerprints", "properties"))
        assert isinstance(result["ruleId"], str) and result["ruleId"] in rules, "result references an unknown rule"
        require_keys(result["properties"], ("severity", "function", "patternSpan"))
        assert isinstance(result["properties"]["severity"], str) and result["properties"]["severity"] in LEVELS
        assert isinstance(result["properties"]["function"], str)
        span = result["properties"]["patternSpan"]
        assert isinstance(span, list) and len(span) == 2
        assert all(type(value) is int and value >= 0 for value in span) and span[1] >= span[0]
        assert result["level"] == LEVELS[result["properties"]["severity"]]
        require_keys(result["message"], ("text",))
        assert isinstance(result["message"]["text"], str) and result["message"]["text"]
        assert isinstance(result["locations"], list) and len(result["locations"]) == 1
        location = result["locations"][0]
        require_keys(location, ("physicalLocation",))
        physical = location["physicalLocation"]
        require_keys(physical, ("artifactLocation", "region"))
        require_keys(physical["artifactLocation"], ("uri",))
        uri = physical["artifactLocation"]["uri"]
        validate_uri(uri)
        assert uri in artifacts, "result artifact is not declared"
        region = physical["region"]
        require_keys(region, ("startLine", "startColumn", "endLine", "endColumn"))
        assert all(type(region[key]) is int and region[key] >= 1 for key in region)
        assert (region["endLine"], region["endColumn"]) >= (region["startLine"], region["startColumn"])
        require_keys(result["partialFingerprints"], ("pyregexshield/v1",))
        expected = "%s:%d:%d:%s" % (uri, region["startLine"], region["startColumn"] - 1, result["ruleId"])
        assert result["partialFingerprints"]["pyregexshield/v1"] == expected, "inconsistent fingerprint"


class SarifStructureTests(unittest.TestCase):
    def report(self):
        findings = tuple(SourceFinding(
            filename="src/café file.py", line=i + 1, column=2, end_line=i + 1, end_column=12,
            function="compile", pattern="(a+)+", flags=0, code="TEST_" + severity.upper(),
            severity=severity, message="Synthetic finding", pattern_span=(0, 5), remediation="Use a bounded form",
        ) for i, severity in enumerate(LEVELS))
        return ScanReport(findings, (), 1, 0).to_sarif()

    def test_all_severities_and_shared_artifact(self):
        document = self.report()
        validate_sarif(document)
        self.assertEqual(len(document["runs"][0]["artifacts"]), 1)
        self.assertEqual([r["level"] for r in document["runs"][0]["results"]],
                         ["error", "error", "warning", "note"])
        self.assertEqual(document, json.loads(json.dumps(document)))

    def test_empty_report(self):
        validate_sarif(ScanReport((), (), 0, 0).to_sarif())

    def test_real_scan_unicode_columns_and_stable_fingerprints(self):
        source = "import re\nlabel = 'π'; re.compile('(a+)+')\n"
        first = scan_python_source(source, filename="src/café file.py").to_sarif()
        second = scan_python_source(source, filename="src/café file.py").to_sarif()
        validate_sarif(first)
        self.assertEqual(first, second)
        region = first["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(region["startColumn"], source.splitlines()[1].index("re.compile") + 1)

    def test_absolute_inputs_in_different_roots_have_identical_relative_reports(self):
        reports = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as directory, patch("os.getcwd", return_value=directory):
                document = scan_python_source("import re; re.compile('(a+)+')", filename=str(Path(directory) / "input file.py")).to_sarif()
                validate_sarif(document)
                self.assertEqual(document["runs"][0]["artifacts"][0]["location"]["uri"], "input%20file.py")
                reports.append(document)
        self.assertEqual(reports[0], reports[1])

    def test_missing_required_fields_are_rejected(self):
        paths = [("version",), ("$schema",), ("runs",),
                 ("runs", 0, "columnKind"), ("runs", 0, "tool", "driver", "version"),
                 ("runs", 0, "artifacts"), ("runs", 0, "results", 0, "locations"),
                 ("runs", 0, "results", 0, "partialFingerprints")]
        for path in paths:
            with self.subTest(path=path):
                document = self.report()
                parent = document
                for key in path[:-1]:
                    parent = parent[key]
                del parent[path[-1]]
                with self.assertRaises(AssertionError):
                    validate_sarif(document)

    def test_inconsistent_fields_are_rejected(self):
        mutations = [
            (lambda d: d.update(version="1.0")),
            (lambda d: d["runs"][0].update(columnKind="utf16CodeUnits")),
            (lambda d: d["runs"][0]["results"][0].update(ruleId="UNKNOWN")),
            (lambda d: d["runs"][0]["results"][0].update(level="note")),
            (lambda d: d["runs"][0]["results"][0]["partialFingerprints"].update({"pyregexshield/v1": "changed"})),
            (lambda d: d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"].update(startColumn=0)),
            (lambda d: d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"].update(endLine=0)),
            (lambda d: d["runs"][0]["artifacts"].clear()),
            (lambda d: d["runs"][0]["artifacts"].append(copy.deepcopy(d["runs"][0]["artifacts"][0]))),
            (lambda d: d["runs"][0]["tool"]["driver"]["rules"].append(copy.deepcopy(d["runs"][0]["tool"]["driver"]["rules"][0]))),
            (lambda d: d["runs"][0]["tool"]["driver"]["rules"][0]["defaultConfiguration"].update(level="note")),
            (lambda d: d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"].update(startLine=True)),
            (lambda d: d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"].update(endColumn=1)),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                document = copy.deepcopy(self.report())
                mutate(document)
                with self.assertRaises(AssertionError):
                    validate_sarif(document)

    def test_absolute_unencoded_and_malformed_uris_are_rejected(self):
        for uri in ("/private/input.py", "file:///private/input.py", "C%3A/synthetic/input.py",
                    "src/space file.py", "src/bad%ZZ.py", "src/input.py#fragment"):
            with self.subTest(uri=uri), self.assertRaises(AssertionError):
                validate_uri(uri)
