"""`athf investigate promote` must allocate hunt IDs atomically (PR #85 review)."""

from pathlib import Path

import yaml
from click.testing import CliRunner

from athf.commands.hunt import get_hunt_directory
from athf.commands.investigate import new as investigate_new
from athf.commands.investigate import promote
from athf.core.hunt_manager import HuntManager


def test_promote_never_overwrites_a_hunt_claimed_by_another_process(tmp_path, monkeypatch):
    runner = CliRunner()
    with runner.isolated_filesystem(temp_dir=tmp_path):
        created = runner.invoke(investigate_new, ["--title", "Odd parent", "--non-interactive"])
        assert created.exit_code == 0, created.output

        # Another creator claims H-0001 after this process took its ID snapshot.
        hunt_dir = get_hunt_directory()
        hunt_dir.mkdir(parents=True)
        claimed = hunt_dir / "H-0001.md"
        claimed.write_text("---\nhunt_id: H-0001\n---\nanother agent's hunt\n")

        real_next = HuntManager.get_next_hunt_id
        snapshots = iter(["H-0001"])

        def stale_then_real(self, prefix="H-"):
            return next(snapshots, None) or real_next(self, prefix=prefix)

        monkeypatch.setattr(HuntManager, "get_next_hunt_id", stale_then_real)

        result = runner.invoke(promote, ["I-0001", "--technique", "T1059.001", "--non-interactive"])

        assert result.exit_code == 0, result.output
        assert claimed.read_text() == "---\nhunt_id: H-0001\n---\nanother agent's hunt\n"
        promoted = hunt_dir / "H-0002.md"
        assert promoted.exists()
        assert "Promoted I-0001 to H-0002" in result.output
        inv_text = Path("investigations/I-0001.md").read_text()
        assert "H-0002" in yaml.safe_load(inv_text.split("---", 2)[1])["related_hunts"]
