"""Hunts created by ATHF must carry the metrics fields `athf hunt scorecard gaps` requires.

Guards the PR #78 review finding that `gaps` called six fields "required"
while `athf hunt new` and the seeded example hunts emitted none of them, so a
brand-new workspace started at 0% and every new hunt was a gap on creation.
Also pins ``data_sources_available`` to a single boolean shape.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

import pytest
import yaml
from click.testing import CliRunner

from athf.commands.hunt import _missing_metrics_fields, hunt
from athf.commands.init import init
from athf.core.metrics_vocabulary import TECHNOLOGY_DOMAINS, infer_technology_domain
from athf.core.template_engine import render_hunt_template

_SEEDED_HUNTS = Path(__file__).resolve().parents[2] / "athf" / "data" / "hunts" / "production"


def _frontmatter(text: str) -> dict:
    return yaml.safe_load(text.split("---", 2)[1])


@pytest.fixture
def workspace(tmp_path):
    """A fresh `athf init` workspace, including its seeded example hunts."""
    from athf.core import attack_matrix

    previous_provider = attack_matrix._provider
    attack_matrix.reset_provider(None)
    runner = CliRunner()
    try:
        with runner.isolated_filesystem(temp_dir=tmp_path):
            result = runner.invoke(init, ["--non-interactive"])
            assert result.exit_code == 0, result.output
            yield runner
    finally:
        attack_matrix.reset_provider(previous_provider)


def _new(runner: CliRunner, title: str, *args: str) -> dict:
    result = runner.invoke(hunt, ["new", "--title", title, "--non-interactive", *args])
    assert result.exit_code == 0, result.output
    newest = max(Path("hunts").rglob("H-*.md"), key=lambda p: p.stem)
    return _frontmatter(newest.read_text(encoding="utf-8"))


def _gaps(runner: CliRunner) -> Dict[str, List[str]]:
    result = runner.invoke(hunt, ["scorecard", "gaps", "--format", "json"])
    payload = json.loads(result.output)
    return {g["hunt_id"]: g["missing_fields"] for g in payload["gaps"]}


class TestHuntNewEmitsMetricsFields:
    def test_fully_specified_hunt_has_no_gaps(self, workspace):
        fm = _new(workspace, "Full", "--technology-domain", "identity", "--data-sources-available")

        assert fm["technology_domain"] == "identity"
        assert fm["data_sources_available"] is True
        assert fm["hunt_id"] not in _gaps(workspace)

    def test_no_data_flag_writes_false(self, workspace):
        fm = _new(workspace, "No data", "--platform", "Linux", "--no-data-sources-available")

        assert fm["data_sources_available"] is False
        assert fm["hunt_id"] not in _gaps(workspace)

    def test_domain_inferred_from_unambiguous_platform(self, workspace):
        fm = _new(workspace, "Mac", "--platform", "macOS", "--data-sources-available")

        assert fm["technology_domain"] == "endpoint"

    def test_domain_not_inferred_from_default_platform(self, workspace):
        """No --platform means the ["Windows"] fallback, which must not imply endpoint."""
        fm = _new(workspace, "AWS role abuse", "--technique", "T1078.004", "--data-sources-available")

        assert fm["technology_domain"] is None
        assert _gaps(workspace)[fm["hunt_id"]] == ["technology_domain"]

    def test_interactive_ambiguous_platform_requires_a_domain(self, workspace):
        """With no inferable default, Enter must not skip the domain prompt."""
        answers = "\n".join([
            "T1078.004", "Cloud hunt", "persistence", "Cloud", "CloudTrail",
            "Tester", "hypothesis",
            "",            # Enter at the domain prompt: must re-ask, not accept None
            "cloud_aws",
            "y",
        ]) + "\n"
        result = workspace.invoke(hunt, ["new"], input=answers)
        assert result.exit_code == 0, result.output

        newest = max(Path("hunts").rglob("H-*.md"), key=lambda p: p.stem)
        fm = _frontmatter(newest.read_text(encoding="utf-8"))
        assert fm["technology_domain"] == "cloud_aws"
        assert fm["data_sources_available"] is True

    def test_unset_fields_are_emitted_blank_and_reported(self, workspace):
        result = workspace.invoke(
            hunt, ["new", "--title", "Bare", "--platform", "Cloud", "--non-interactive"]
        )
        assert result.exit_code == 0, result.output
        assert "Metrics fields left blank" in result.output

        newest = max(Path("hunts").rglob("H-*.md"), key=lambda p: p.stem)
        fm = _frontmatter(newest.read_text(encoding="utf-8"))
        # Keys are present (discoverable) but not guessed.
        for key in ("technology_domain", "data_sources_available", "completed_date", "output_type", "output_criticality"):
            assert key in fm and fm[key] is None
        assert sorted(_gaps(workspace)[fm["hunt_id"]]) == ["data_sources_available", "technology_domain"]

    def test_invalid_domain_rejected(self, workspace):
        result = workspace.invoke(
            hunt, ["new", "--title", "x", "--technology-domain", "mainframe", "--non-interactive"]
        )
        assert result.exit_code != 0


class TestTemplateRendering:
    def test_values_rendered(self):
        fm = _frontmatter(render_hunt_template(
            "H-0001", "t", technology_domain="cloud_aws", data_sources_available=False
        ))
        assert fm["technology_domain"] == "cloud_aws"
        assert fm["data_sources_available"] is False

    def test_old_workspace_template_snapshot_still_gets_fields(self, tmp_path, monkeypatch):
        """A HUNT_TEMPLATE.j2 snapshotted before these fields existed must not drop them."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "templates").mkdir()
        (tmp_path / "templates" / "HUNT_TEMPLATE.j2").write_text(
            "---\nhunt_id: {{ hunt_id }}\ntitle: {{ title }}\nhunter: {{ hunter }}\n---\n# {{ hunt_id }}\n",
            encoding="utf-8",
        )
        fm = _frontmatter(render_hunt_template(
            "H-0001", "t", technology_domain="endpoint", data_sources_available=True
        ))
        assert fm["technology_domain"] == "endpoint"
        assert fm["data_sources_available"] is True


class TestSeededExamples:
    def test_fresh_workspace_has_no_gaps(self, workspace):
        assert _gaps(workspace) == {}

    @pytest.mark.parametrize("path", sorted(_SEEDED_HUNTS.rglob("H-*.md")), ids=lambda p: p.stem)
    def test_bundled_example_is_complete(self, path):
        fm = _frontmatter(path.read_text(encoding="utf-8"))
        assert _missing_metrics_fields(fm) == []
        assert fm["technology_domain"] in TECHNOLOGY_DOMAINS


class TestDataSourcesAvailableShape:
    @pytest.mark.parametrize("value", ["EDR process telemetry", "none - no telemetry", ["EDR"], ""])
    def test_non_boolean_value_is_a_gap(self, value):
        fm = {"status": "planning", "technology_domain": "endpoint", "hunt_type": "hypothesis",
              "data_sources_available": value}
        assert _missing_metrics_fields(fm) == ["data_sources_available"]

    @pytest.mark.parametrize("value", [True, False, "true", "no"])
    def test_boolean_value_is_complete(self, value):
        fm = {"status": "planning", "technology_domain": "endpoint", "hunt_type": "hypothesis",
              "data_sources_available": value}
        assert _missing_metrics_fields(fm) == []


class TestInferTechnologyDomain:
    @pytest.mark.parametrize("platforms,expected", [
        (["Windows"], "endpoint"),
        (["Windows", "Linux", "macOS"], "endpoint"),
        (["AWS"], "cloud_aws"),
        (["Cloud"], None),
        (["Windows", "AWS"], None),
        ([], None),
    ])
    def test_inference(self, platforms, expected):
        assert infer_technology_domain(platforms) == expected
