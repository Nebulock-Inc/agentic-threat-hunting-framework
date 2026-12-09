"""Regression tests for concurrent framework-managed file creation."""

import errno
from concurrent.futures import ThreadPoolExecutor

import pytest
import yaml

from athf.core.hunt_manager import HuntManager, _acquire_windows_lock
from athf.core.investigation_parser import create_investigation_file_atomic
from athf.core.research_manager import ResearchManager


class _FakeHandle:
    def fileno(self):
        return 7


def test_windows_lock_retries_contention():
    attempts = 0

    def locking(fd, mode, size):
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise OSError(errno.EACCES, "lock contention")

    _acquire_windows_lock(_FakeHandle(), locking, 1, poll_interval=0)
    assert attempts == 3


def test_windows_lock_propagates_unrelated_errors():
    def locking(fd, mode, size):
        raise OSError(errno.EBADF, "bad handle")

    with pytest.raises(OSError, match="bad handle"):
        _acquire_windows_lock(_FakeHandle(), locking, 1, poll_interval=0)


def test_parallel_hunt_creation_allocates_unique_ids(tmp_path):
    hunts_dir = tmp_path / "hunts"
    destination = hunts_dir / "production" / "2026" / "Q4"

    def create(index):
        manager = HuntManager(hunts_dir)
        return manager.create_hunt_file_atomic(
            destination,
            lambda hunt_id: f"---\nhunt_id: {hunt_id}\ntitle: Hunt {index}\n---\n",
        )

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(create, range(20)))

    ids = [hunt_id for hunt_id, _ in results]
    assert len(set(ids)) == 20
    assert len(list(hunts_dir.rglob("H-*.md"))) == 20
    assert (tmp_path / ".athf" / "locks" / "hunt-id-allocation.lock").exists()


def test_parallel_hunt_creation_is_unique_across_destinations(tmp_path):
    hunts_dir = tmp_path / "hunts"
    destinations = [
        hunts_dir / "production" / "2026" / "Q4",
        hunts_dir / "test" / "2026" / "Q4",
    ]

    def create(index):
        manager = HuntManager(hunts_dir)
        return manager.create_hunt_file_atomic(
            destinations[index % 2],
            lambda hunt_id: f"---\nhunt_id: {hunt_id}\ntitle: Hunt {index}\n---\n",
        )

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(create, range(20)))

    assert len({hunt_id for hunt_id, _ in results}) == 20
    assert len(list(hunts_dir.rglob("H-*.md"))) == 20


def test_parallel_investigation_creation_allocates_unique_ids(tmp_path):
    investigations_dir = tmp_path / "investigations"

    def create(index):
        return create_investigation_file_atomic(
            investigations_dir,
            lambda investigation_id: (f"---\ninvestigation_id: {investigation_id}\ntitle: Investigation {index}\n---\n"),
        )

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(create, range(20)))

    ids = [investigation_id for investigation_id, _ in results]
    assert len(set(ids)) == 20
    assert len(list(investigations_dir.glob("I-*.md"))) == 20


def test_parallel_research_creation_never_overwrites(tmp_path):
    research_dir = tmp_path / "research"

    def create(index):
        manager = ResearchManager(research_dir)
        return manager.create_research_file(
            "R-0001",
            f"Topic {index}",
            f"# R-0001: Topic {index}\n",
            {"status": "completed"},
        )

    with ThreadPoolExecutor(max_workers=20) as pool:
        paths = list(pool.map(create, range(20)))

    assert len({path.stem for path in paths}) == 20
    assert len(list(research_dir.glob("R-*.md"))) == 20
    for path in paths:
        text = path.read_text()
        frontmatter = yaml.safe_load(text.split("---", 2)[1])
        assert frontmatter["research_id"] == path.stem
        assert text.split("---", 2)[2].lstrip().startswith(f"# {path.stem}:")


def test_allocators_count_filenames_with_missing_metadata(tmp_path):
    research_dir = tmp_path / "research"
    research_dir.mkdir()
    (research_dir / "R-0001.md").write_text("---\nresearch_id:\n---\n")
    assert ResearchManager(research_dir).get_next_research_id() == "R-0002"

    investigations_dir = tmp_path / "investigations"
    investigations_dir.mkdir()
    (investigations_dir / "I-0001.md").write_text(
        "---\ninvestigation_id:\ntitle: Empty ID\ndate: 2026-12-09\n---\n"
    )
    assert create_investigation_file_atomic(
        investigations_dir,
        lambda investigation_id: f"---\ninvestigation_id: {investigation_id}\n---\n",
    )[0] == "I-0002"
