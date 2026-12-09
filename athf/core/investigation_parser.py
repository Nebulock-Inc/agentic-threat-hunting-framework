"""Parse investigation files (YAML frontmatter + markdown).

Investigation parser is simpler than hunt parser:
- Minimal validation (only ID, title, date required)
- No LOCK section validation (optional/flexible content)
- No findings count validation (investigations not tracked in metrics)
"""

import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import yaml

from athf.utils.validation import validate_investigation_id


class InvestigationParser:
    """Parser for ATHF investigation files."""

    def __init__(self, file_path: Path):
        """Initialize parser with investigation file path."""
        self.file_path = Path(file_path)
        self.frontmatter: Dict[str, Any] = {}
        self.content = ""

    def parse(self) -> Dict[str, Any]:
        """Parse investigation file and return structured data.

        Returns:
            Dict containing frontmatter and content
        """
        if not self.file_path.exists():
            raise FileNotFoundError(f"Investigation file not found: {self.file_path}")

        with open(self.file_path, "r", encoding="utf-8") as f:
            content = f.read()

        # Parse YAML frontmatter
        self.frontmatter = self._parse_frontmatter(content)

        # Extract main content (after frontmatter)
        self.content = self._extract_content(content)

        return {
            "file_path": str(self.file_path),
            "investigation_id": self.frontmatter.get("investigation_id"),
            "frontmatter": self.frontmatter,
            "content": self.content,
        }

    def _parse_frontmatter(self, content: str) -> Dict[str, Any]:
        """Extract and parse YAML frontmatter.

        Args:
            content: Full file content

        Returns:
            Dict of frontmatter fields
        """
        # Match YAML frontmatter between --- delimiters
        frontmatter_pattern = r"^---\s*\n(.*?)\n---\s*\n"
        match = re.match(frontmatter_pattern, content, re.DOTALL)

        if not match:
            return {}

        frontmatter_text = match.group(1)

        try:
            return yaml.safe_load(frontmatter_text) or {}
        except yaml.YAMLError as e:
            raise ValueError(f"Invalid YAML frontmatter: {e}")

    def _extract_content(self, content: str) -> str:
        """Extract content after frontmatter.

        Args:
            content: Full file content

        Returns:
            Content after frontmatter
        """
        # Remove frontmatter
        frontmatter_pattern = r"^---\s*\n.*?\n---\s*\n"
        content_without_fm = re.sub(frontmatter_pattern, "", content, count=1, flags=re.DOTALL)

        return content_without_fm.strip()

    def validate(self) -> Tuple[bool, List[str]]:
        """Validate investigation structure.

        Lightweight validation - only checks minimal required fields.
        Does NOT validate LOCK sections or findings counts.

        Returns:
            Tuple of (is_valid, list of error messages)
        """
        errors = []

        # Check frontmatter exists
        if not self.frontmatter:
            errors.append("Missing YAML frontmatter")
            return (False, errors)

        # Check required frontmatter fields (minimal)
        required_fields = ["investigation_id", "title", "date"]
        for field in required_fields:
            if field not in self.frontmatter:
                errors.append(f"Missing required frontmatter field: {field}")

        # Validate investigation_id format (e.g., I-0001)
        investigation_id = self.frontmatter.get("investigation_id", "")
        if investigation_id and not re.match(r"^I-\d{4}$", investigation_id):
            errors.append(f"Invalid investigation_id format: {investigation_id} (expected format: I-0001)")

        # Validate file name matches investigation_id
        if investigation_id:
            expected_filename = f"{investigation_id}.md"
            if self.file_path.name != expected_filename:
                errors.append(f"File name mismatch: {self.file_path.name} (expected: {expected_filename})")

        # Validate type field if present
        investigation_type = self.frontmatter.get("type")
        valid_types = ["finding", "baseline", "exploratory", "other"]
        if investigation_type and investigation_type not in valid_types:
            errors.append(f"Invalid investigation type: {investigation_type} (expected one of: {', '.join(valid_types)})")

        return (len(errors) == 0, errors)


def parse_investigation_file(file_path: Path) -> Dict[str, Any]:
    """Convenience function to parse an investigation file.

    Args:
        file_path: Path to investigation file

    Returns:
        Parsed investigation data
    """
    parser = InvestigationParser(file_path)
    return parser.parse()


def validate_investigation_file(file_path: Path) -> Tuple[bool, List[str]]:
    """Convenience function to validate an investigation file.

    Args:
        file_path: Path to investigation file

    Returns:
        Tuple of (is_valid, list of error messages)
    """
    parser = InvestigationParser(file_path)
    parser.parse()
    return parser.validate()


def find_investigation_file(investigations_dir: Path, investigation_id: str) -> Optional[Path]:
    """Resolve an investigation ID to a file, searching subdirectories.

    Mirrors HuntManager.find_hunt_file: prefer the flat path (where
    `athf investigate new` writes), then fall back to a recursive search so
    investigations organized into subdirectories stay reachable.

    Args:
        investigations_dir: Root investigations directory
        investigation_id: Investigation ID (e.g. I-0001)

    Returns:
        Path to the investigation file, or None if it does not exist or
        resolves outside investigations_dir.
    """
    if not validate_investigation_id(investigation_id):
        return None

    candidates = [investigations_dir / f"{investigation_id}.md"]
    candidates.extend(sorted(investigations_dir.rglob(f"{investigation_id}.md")))

    for candidate in candidates:
        if not candidate.exists():
            continue
        # Keep the containment check: rglob cannot escape the root, but a
        # symlinked subdirectory can.
        try:
            candidate.resolve().relative_to(investigations_dir.resolve())
        except (ValueError, OSError):
            continue
        return candidate

    return None


def get_all_investigations(investigations_dir: Path) -> List[Dict[str, Any]]:
    """Get all investigation files from the investigations directory.

    Args:
        investigations_dir: Path to investigations directory

    Returns:
        List of parsed investigation data (sorted by investigation_id)
    """
    investigations_dir = Path(investigations_dir)

    if not investigations_dir.exists():
        return []

    # Find all I-*.md files, including those organized into subdirectories
    # (e.g. investigations/2026/Q3/I-0001.md). Hunts and research already
    # recurse; investigations must too, or nested files become invisible to
    # get_next_investigation_id() and their IDs get handed out a second time.
    investigation_files = investigations_dir.rglob("I-*.md")

    investigations = []
    for file_path in sorted(investigation_files):
        try:
            investigation = parse_investigation_file(file_path)
            investigations.append(investigation)
        except Exception as e:
            # Skip invalid files but log the error
            print(f"Warning: Failed to parse {file_path}: {e}")
            continue

    # Sort by investigation_id, not by path, so nesting does not reorder results
    investigations.sort(key=lambda i: i.get("investigation_id") or "")

    return investigations


def get_next_investigation_id(investigations_dir: Path) -> str:
    """Get the next available investigation ID.

    Args:
        investigations_dir: Path to investigations directory

    Returns:
        Next investigation ID (e.g., "I-0001", "I-0042")
    """
    investigations_dir = Path(investigations_dir)

    # Include filenames even when their contents are not parseable yet. An
    # exclusive creator makes the filename visible before its write finishes.
    max_id = 0
    for file_path in investigations_dir.rglob("I-*.md"):
        match = re.match(r"^I-(\d{4})$", file_path.stem)
        if match:
            max_id = max(max_id, int(match.group(1)))
        # Also support legacy files whose frontmatter ID differs from the
        # filename, without logging expected parse failures for files another
        # process is still writing.
        try:
            investigation = parse_investigation_file(file_path)
        except Exception:
            continue
        investigation_id = investigation.get("investigation_id", "")
        if isinstance(investigation_id, str):
            frontmatter_match = re.match(r"^I-(\d{4})$", investigation_id)
            if frontmatter_match:
                max_id = max(max_id, int(frontmatter_match.group(1)))

    # Return next ID with zero-padding
    return f"I-{max_id + 1:04d}"


def create_investigation_file_atomic(
    investigations_dir: Path,
    content_factory: Callable[[str], str],
    max_attempts: int = 50,
) -> Tuple[str, Path]:
    """Allocate an investigation ID and exclusively create its file."""
    investigations_dir = Path(investigations_dir)
    investigations_dir.mkdir(parents=True, exist_ok=True)

    for _ in range(max_attempts):
        investigation_id = get_next_investigation_id(investigations_dir)
        investigation_file = investigations_dir / f"{investigation_id}.md"
        content = content_factory(investigation_id)
        try:
            handle = open(investigation_file, "x", encoding="utf-8")
        except FileExistsError:
            continue
        # Only a file this call created may be removed on a failed write.
        try:
            with handle:
                handle.write(content)
        except BaseException:
            investigation_file.unlink(missing_ok=True)
            raise
        return investigation_id, investigation_file

    raise RuntimeError(f"Could not allocate a unique investigation ID after {max_attempts} attempts")
