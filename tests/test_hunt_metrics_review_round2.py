"""Regression tests for the second round of PR #78 review findings."""

from __future__ import annotations

import json
from datetime import date, datetime
from pathlib import Path

import pytest
from click.testing import CliRunner

from athf.commands.hunt import hunt
from athf.core.hunt_guards import check_negative_durations
from athf.core.hunt_metrics import (
    _has_data_available,
    parse_data_available,
    _parse_date_field,
    calculate_metrics,
    format_metrics,
    format_quarterly_scorecard,
)
from athf.core.hunt_metrics_enhanced import drill_down_detections

Q1 = (date(2025, 1, 1), date(2025, 3, 31))


def _workspace(tmp_path: Path) -> Path:
    prod = tmp_path / "hunts" / "production"
    prod.mkdir(parents=True)
    return prod


def _hunt(prod: Path, hunt_id: str, body: str) -> None:
    text = f"---\nhunt_id: {hunt_id}\ntitle: {hunt_id} title\n{body}---\n\n# {hunt_id}\n"
    (prod / f"{hunt_id}.md").write_text(text, encoding="utf-8")


def _completed(extra: str = "", start: str = "2025-01-10", end: str = "2025-01-12") -> str:
    return f"status: completed\ndate: {start}\ncompleted_date: {end}\n{extra}"


class TestDatetimeFrontmatter:
    def test_parse_date_field_normalizes_datetime(self) -> None:
        parsed = _parse_date_field(datetime(2025, 1, 15, 10, 0))
        assert parsed == date(2025, 1, 15)
        assert type(parsed) is date

    def test_metrics_with_timestamped_dates(self, tmp_path: Path) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed(start="2025-01-10 09:00:00", end="2025-01-12 17:30:00"))

        m = calculate_metrics(prod, *Q1, "2025-Q1")
        assert m.completed_hunts == 1
        assert m.avg_duration_days == 2

    def test_drill_down_with_timestamped_dates(self, tmp_path: Path) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed("related_detections: [D-1]\n", start="2025-01-10 09:00:00"))

        assert drill_down_detections(prod, *Q1) == [("H-0001", "H-0001 title", 1)]

    def test_negative_duration_guard_with_timestamps(self) -> None:
        hunts = [{
            "hunt_id": "H-0001",
            "status": "completed",
            "date": datetime(2025, 1, 10, 9),
            "completed_date": datetime(2025, 1, 5, 9),
        }]
        assert check_negative_durations(hunts) == [("H-0001", -5)]

    def test_cli_metrics_with_timestamped_dates(self, tmp_path: Path, monkeypatch) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed(start="2025-01-10 09:00:00", end="2025-01-12 17:30:00"))
        monkeypatch.setenv("ATHF_HUNT_DIR", str(prod))

        result = CliRunner().invoke(hunt, ["scorecard", "--period", "2025-Q1", "--format", "json"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.output)["completed_hunts"] == 1


class TestSuccessCount:
    def test_one_of_three_prints_one(self, tmp_path: Path) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed("true_positives: 1\n"))
        _hunt(prod, "H-0002", _completed("true_positives: 0\n"))
        _hunt(prod, "H-0003", _completed("true_positives: 0\n"))

        m = calculate_metrics(prod, *Q1, "2025-Q1")
        assert m.successful_hunts == 1
        assert "(1 hunts with TP)" in format_metrics(m)


class TestScalarFields:
    def test_scalar_related_detections_counts_as_one(self, tmp_path: Path) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed("related_detections: DET-2025-001\n"))

        assert calculate_metrics(prod, *Q1, "2025-Q1").detections_created == 1
        assert drill_down_detections(prod, *Q1) == [("H-0001", "H-0001 title", 1)]

    def test_scalar_tactics_and_techniques(self, tmp_path: Path) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed("tactics: credential-access\ntechniques: T1003.001\n"))

        m = calculate_metrics(prod, *Q1, "2025-Q1")
        assert m.tactics_covered == ["credential-access"]
        assert m.techniques_covered == ["T1003.001"]

    def test_string_findings_count_is_coerced(self, tmp_path: Path) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed('findings_count: "2"\n'))
        _hunt(prod, "H-0002", _completed("findings_count: lots\n"))

        assert calculate_metrics(prod, *Q1, "2025-Q1").total_findings == 2


class TestDataAvailable:
    """``data_sources_available`` is a boolean; free text is invalid, not guessed."""

    @pytest.mark.parametrize("value", [True, "true", "True", "yes"])
    def test_boolean_yes_counts_as_available(self, value) -> None:
        assert parse_data_available(value) is True
        assert _has_data_available(value) is True

    @pytest.mark.parametrize("value", [False, "false", "no"])
    def test_boolean_no_counts_as_unavailable(self, value) -> None:
        assert parse_data_available(value) is False
        assert _has_data_available(value) is False

    @pytest.mark.parametrize("value", [
        "EDR process telemetry",
        "EDR: none",
        "partial",
        "none - no telemetry",
        "unavailable",
        ["EDR"],
        [],
        None,
        "",
        1,
    ])
    def test_non_boolean_values_are_invalid(self, value) -> None:
        assert parse_data_available(value) is None
        assert _has_data_available(value) is False


class TestExcludeFromMetrics:
    @pytest.mark.parametrize("value", ['"false"', "'no'", '"0"', "false"])
    def test_falsey_values_do_not_exclude(self, tmp_path: Path, value: str) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed(f"exclude_from_metrics: {value}\nrelated_detections: [D-1]\n"))

        assert calculate_metrics(prod, *Q1, "2025-Q1").completed_hunts == 1
        assert len(drill_down_detections(prod, *Q1)) == 1

    @pytest.mark.parametrize("value", ["true", '"true"', "yes"])
    def test_truthy_values_exclude(self, tmp_path: Path, value: str) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed(f"exclude_from_metrics: {value}\n"))

        assert calculate_metrics(prod, *Q1, "2025-Q1").completed_hunts == 0


class TestScorecard:
    def _row(self, table, label: str) -> list:
        idx = list(table.columns[1]._cells).index(label)
        return [col._cells[idx] for col in table.columns]

    def test_repeat_row_label_matches_metric(self, tmp_path: Path) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed())
        table = format_quarterly_scorecard(calculate_metrics(prod, *Q1, "2025-Q1"))

        labels = list(table.columns[1]._cells)
        assert "Unplanned repeat hunts" in labels
        assert "Hunts repeated more than twice" not in labels

    def test_technologies_shows_zero_when_previous_has_none(self, tmp_path: Path) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed("technology_domain: endpoint\n"))
        _hunt(prod, "H-0002", _completed(start="2024-11-01", end="2024-11-02"))
        current = calculate_metrics(prod, *Q1, "2025-Q1")
        previous = calculate_metrics(prod, date(2024, 10, 1), date(2024, 12, 31), "2024-Q4")

        row = self._row(format_quarterly_scorecard(current, previous), "Technologies hunted")
        assert row[2:] == ["0", "1", "↑"]

    def test_technologies_trend_blank_without_previous(self, tmp_path: Path) -> None:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed("technology_domain: endpoint\n"))

        row = self._row(format_quarterly_scorecard(calculate_metrics(prod, *Q1, "2025-Q1")), "Technologies hunted")
        assert row[2:] == ["---", "1", "--"]


class TestCliFlags:
    @pytest.fixture
    def prod(self, tmp_path: Path, monkeypatch) -> Path:
        prod = _workspace(tmp_path)
        _hunt(prod, "H-0001", _completed("related_detections: [D-1]\ntrue_positives: 1\n"))
        monkeypatch.setenv("ATHF_HUNT_DIR", str(prod))
        return prod

    @pytest.mark.parametrize("args", [
        ["--drill-down", "detections"],
        ["--top-performers", "5"],
    ])
    def test_drill_down_rejects_json(self, prod: Path, args: list) -> None:
        result = CliRunner().invoke(hunt, ["scorecard", "--period", "2025-Q1", *args, "--format", "json"])
        assert result.exit_code == 2
        assert "JSON" in result.output

    def test_period_with_start_end_is_rejected(self, prod: Path) -> None:
        result = CliRunner().invoke(
            hunt, ["scorecard", "--period", "2025-Q1", "--start", "2025-02-01", "--end", "2025-02-28"]
        )
        assert result.exit_code == 2
        assert "--period" in result.output and "--start" in result.output

    @pytest.mark.parametrize("args", [["--start", "2025-01-01"], ["--end", "2025-03-31"]])
    def test_half_open_range_is_rejected(self, prod: Path, args: list) -> None:
        result = CliRunner().invoke(hunt, ["scorecard", *args])
        assert result.exit_code == 2
        assert "--start and --end" in result.output


class TestGapsNoHunts:
    def test_unparseable_hunts_do_not_claim_complete(self, tmp_path: Path, monkeypatch) -> None:
        prod = _workspace(tmp_path)
        (prod / "H-0001.md").write_text("no frontmatter here\n", encoding="utf-8")
        monkeypatch.setenv("ATHF_HUNT_DIR", str(prod))

        result = CliRunner().invoke(hunt, ["scorecard", "gaps"])
        assert result.exit_code == 1
        assert "All hunts have complete metrics fields" not in result.output
        assert "No hunt files with valid frontmatter" in result.output
