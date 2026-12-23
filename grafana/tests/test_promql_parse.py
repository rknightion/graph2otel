"""Every committed PromQL expression must parse.

``promtool check rules`` reads each dashboard query, variable query and alert
rule expression with Prometheus's own parser. A missing promtool fails the test
and never skips it: ``just grafana-check`` installs the pinned one in ``.tools/``.
"""

import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml  # noqa: TID251 - reads the committed rule bytes with an independent parser

ROOT = pathlib.Path(__file__).resolve().parents[2]

# Grafana expands these before Prometheus sees the query. Variables inside quoted
# matchers stay as they are, because any string parses there.
_GRAFANA_MACROS = (
    (re.compile(r"\$\{__(?:from|to)(?::[^}]*)?\}"), "0"),
    (re.compile(r"\$__(?:rate_)?interval\b"), "5m"),
    (re.compile(r"\$__range\b"), "1h"),
)
_LABEL_NAME = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")
_LABEL_VALUES = re.compile(r"label_values\((?:(.*),\s*)?([^,(){}]+)\)", re.DOTALL)
_LEGEND_LABEL = re.compile(r"\{\{\s*([^{}]*?)\s*\}\}")


def _prometheus_queries(node):
    if isinstance(node, dict):
        if node.get("kind") == "DataQuery" and node.get("group") == "prometheus":
            yield node["spec"]
        for value in node.values():
            yield from _prometheus_queries(value)
    elif isinstance(node, list):
        for item in node:
            yield from _prometheus_queries(item)


def _collect():
    """(source, expr) pairs, plus (source, label) pairs that must be label names."""
    exprs, labels = [], []
    for path in sorted((ROOT / "dashboards").glob("*.json")):
        for spec in _prometheus_queries(json.loads(path.read_text())):
            if "expr" in spec:
                exprs.append((path.name, spec["expr"]))
                for label in _LEGEND_LABEL.findall(spec.get("legendFormat", "")):
                    labels.append((path.name, label))
                continue
            match = _LABEL_VALUES.fullmatch(spec["query"])
            if match is None:
                exprs.append((path.name, spec["query"]))
                continue
            if match.group(1):
                exprs.append((path.name, match.group(1)))
            labels.append((path.name, match.group(2).strip()))
    for path in sorted((ROOT / "alerts" / "rules").glob("*.yaml")):
        for node in yaml.safe_load(path.read_text())["spec"]["expressions"].values():
            model = node["model"]
            if model["datasource"]["type"] == "prometheus":
                exprs.append((path.name, model["expr"]))
    return exprs, labels


class PromQLParseTest(unittest.TestCase):
    def _check(self, exprs):
        """Parse expressions as the recording rules check_0, check_1 and so on."""
        promtool = shutil.which("promtool")
        if promtool is None:
            self.fail("promtool is not on PATH: run `just grafana-check`")
        rules = [{"record": f"check_{index}", "expr": expr} for index, expr in enumerate(exprs)]
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "rules.yml"
            # JSON is YAML, so no quoting of the expressions is needed.
            path.write_text(json.dumps({"groups": [{"name": "parse", "rules": rules}]}))
            return subprocess.run(
                [promtool, "check", "rules", "--lint=none", str(path)],
                capture_output=True,
                check=False,
                text=True,
                timeout=60,
            )

    def test_the_parser_rejects_a_dotted_label_name(self):
        # Some promtool releases accept these, which would empty the gate below.
        result = self._check(["sum by (a.b) (up)"])
        self.assertNotEqual(0, result.returncode, "this promtool accepts dotted label names")

    def test_every_expression_parses(self):
        exprs, _ = _collect()
        sources = {source for source, _ in exprs}
        self.assertIn("graph2otel.json", sources)
        self.assertIn("graph2otel-teams.json", sources)
        self.assertTrue(any(source.endswith(".yaml") for source in sources))

        expanded = []
        for _, expr in exprs:
            for pattern, value in _GRAFANA_MACROS:
                expr = pattern.sub(value, expr)
            expanded.append(expr)
        result = self._check(expanded)
        if result.returncode:
            output = result.stdout + result.stderr
            named = sorted({int(n) for n in re.findall(r"check_(\d+)", output)})
            self.fail(output + "".join(f"\ncheck_{n}: {exprs[n][0]}: {exprs[n][1]}" for n in named))

    def test_every_label_reference_is_a_label_name(self):
        _, labels = _collect()
        self.assertTrue(labels)
        bad = sorted({pair for pair in labels if not _LABEL_NAME.fullmatch(pair[1])})
        self.assertEqual([], bad)


if __name__ == "__main__":
    unittest.main()
