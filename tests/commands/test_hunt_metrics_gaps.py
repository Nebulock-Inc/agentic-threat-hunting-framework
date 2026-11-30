"""Regression tests for ``athf hunt scorecard gaps``.

The command shipped with two defects this file guards against:

1. It referenced ``find_hunt_directory`` without importing it in the ``gaps``
   function's scope, so any invocation raised ``NameError``.
2. It resolved hunts via a bare ``HuntManager()`` (cwd-relative) instead of
   ``find_hunt_directory()``, so it ignored ``ATHF_HUNT_DIR`` and disagreed
   with the ``metrics`` command about which hunts are in scope.
"""

from pathlib import Path

from click.testing import CliRunner

from athf.commands.hunt import hunt

_COMPLETE = """---
hunt_id: H-9001
title: Complete Hunt
status: completed
date: 2025-01-01
technology_domain: endpoint
hunt_type: hypothesis
data_sources_available: true
completed_date: 2025-01-02
output_type: detection
output_criticality: high
---

# H-9001
"""

_GAPPY = """---
hunt_id: H-9002
title: Gappy Hunt
status: completed
date: 2025-01-01
---

# H-9002
"""


def _seed(tmp_path: Path) -> Path:
    prod = tmp_path / "hunts" / "production" / "2025" / "Q1"
    prod.mkdir(parents=True)
    (prod / "H-9001.md").write_text(_COMPLETE)
    (prod / "H-9002.md").write_text(_GAPPY)
    return tmp_path / "hunts" / "production"


class TestHuntMetricsGaps:
    def test_gaps_runs_and_honors_env_dir(self, tmp_path, monkeypatch):
        """Does not crash, and scans the ATHF_HUNT_DIR tree (not cwd)."""
        hunt_root = _seed(tmp_path)
        monkeypatch.setenv("ATHF_HUNT_DIR", str(hunt_root))

        result = CliRunner().invoke(hunt, ["scorecard", "gaps"])

        assert "NameError" not in result.output, result.output
        # Reporting alone never fails; gates are opt-in (--strict / --min-completion).
        assert result.exit_code == 0, result.output
        assert "H-9002" in result.output  # the hunt with gaps is reported

    def test_gaps_strict_exits_nonzero_on_any_gap(self, tmp_path, monkeypatch):
        hunt_root = _seed(tmp_path)
        monkeypatch.setenv("ATHF_HUNT_DIR", str(hunt_root))

        result = CliRunner().invoke(hunt, ["scorecard", "gaps", "--strict"])

        assert "NameError" not in result.output, result.output
        assert result.exit_code == 1, result.output

    def test_gaps_json_format_is_parseable(self, tmp_path, monkeypatch):
        import json

        hunt_root = _seed(tmp_path)
        monkeypatch.setenv("ATHF_HUNT_DIR", str(hunt_root))

        result = CliRunner().invoke(hunt, ["scorecard", "gaps", "--format", "json"])

        assert "NameError" not in result.output, result.output
        payload = json.loads(result.output)
        assert payload  # non-empty JSON object/array


class TestGapsExitCodesAndVocabulary:
    def test_min_completion_gate(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ATHF_HUNT_DIR", str(_seed(tmp_path)))  # 1 of 2 complete -> 50%

        assert CliRunner().invoke(hunt, ["scorecard", "gaps", "--min-completion", "50"]).exit_code == 0
        assert CliRunner().invoke(hunt, ["scorecard", "gaps", "--min-completion", "51"]).exit_code == 1

    def test_min_completion_out_of_range_is_usage_error(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ATHF_HUNT_DIR", str(_seed(tmp_path)))

        assert CliRunner().invoke(hunt, ["scorecard", "gaps", "--min-completion", "101"]).exit_code == 2

    def test_out_of_vocabulary_values_are_gaps(self, tmp_path, monkeypatch):
        import json

        prod = tmp_path / "hunts" / "production" / "2025" / "Q1"
        prod.mkdir(parents=True)
        bad = (_COMPLETE.replace("H-9001", "H-9003")
               .replace("hunt_type: hypothesis", "hunt_type: banana")
               .replace("technology_domain: endpoint", "technology_domain: mainframe")
               .replace("output_type: detection", "output_type: vibes")
               .replace("output_criticality: high", "output_criticality: spicy"))
        (prod / "H-9003.md").write_text(bad)
        # Case/separator variants of hunt_type are accepted, matching `hunt stats`.
        ok = _COMPLETE.replace("H-9001", "H-9004").replace("hunt_type: hypothesis", "hunt_type: Model_Assisted")
        (prod / "H-9004.md").write_text(ok)
        monkeypatch.setenv("ATHF_HUNT_DIR", str(tmp_path / "hunts" / "production"))

        result = CliRunner().invoke(hunt, ["scorecard", "gaps", "--format", "json"])
        gaps = {g["hunt_id"]: sorted(g["missing_fields"]) for g in json.loads(result.output)["gaps"]}

        assert gaps == {"H-9003": ["hunt_type", "output_criticality", "output_type", "technology_domain"]}


class TestScorecardRename:
    """`athf hunt metrics` collided with `athf metrics`; it is now `hunt scorecard`."""

    def test_scorecard_is_listed_and_alias_is_hidden(self):
        help_text = CliRunner().invoke(hunt, ["--help"]).output
        assert "scorecard" in help_text
        assert "metrics" not in [line.split()[0] for line in help_text.splitlines() if line.startswith("  ") and line.split()]

    def test_deprecated_alias_still_works_and_keeps_stdout_clean(self, tmp_path, monkeypatch):
        import json

        monkeypatch.setenv("ATHF_HUNT_DIR", str(_seed(tmp_path)))
        runner = CliRunner(mix_stderr=False) if "mix_stderr" in CliRunner.__init__.__code__.co_varnames else CliRunner()

        old = runner.invoke(hunt, ["metrics", "gaps", "--format", "json"])
        new = runner.invoke(hunt, ["scorecard", "gaps", "--format", "json"])

        assert old.exit_code == new.exit_code == 0
        assert json.loads(old.stdout) == json.loads(new.stdout)
        assert "athf hunt scorecard" in old.stderr
        assert "athf hunt scorecard" not in new.stderr
