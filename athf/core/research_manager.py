"""Manage research files and operations."""

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional

if TYPE_CHECKING:
    from athf.agents.llm.hypothesis_generator import ResearchContext

import yaml

from athf.utils.validation import validate_research_id


class ResearchParser:
    """Parser for research files (YAML frontmatter + markdown)."""

    def __init__(self, file_path: Path) -> None:
        """Initialize parser with research file path."""
        self.file_path = Path(file_path)
        self.frontmatter: Dict[str, Any] = {}
        self.content = ""
        self.sections: Dict[str, str] = {}

    def parse(self) -> Dict[str, Any]:
        """Parse research file and return structured data.

        Returns:
            Dict containing frontmatter, content, and sections
        """
        if not self.file_path.exists():
            raise FileNotFoundError(f"Research file not found: {self.file_path}")

        with open(self.file_path, "r", encoding="utf-8") as f:
            content = f.read()

        # Parse YAML frontmatter
        self.frontmatter = self._parse_frontmatter(content)

        # Extract main content (after frontmatter)
        self.content = self._extract_content(content)

        # Parse research sections
        self.sections = self._parse_sections(self.content)

        return {
            "file_path": str(self.file_path),
            "research_id": self.frontmatter.get("research_id"),
            "frontmatter": self.frontmatter,
            "content": self.content,
            "sections": self.sections,
        }

    def _parse_frontmatter(self, content: str) -> Dict[str, Any]:
        """Extract and parse YAML frontmatter."""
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
        """Extract content after frontmatter."""
        frontmatter_pattern = r"^---\s*\n.*?\n---\s*\n"
        content_without_fm = re.sub(frontmatter_pattern, "", content, count=1, flags=re.DOTALL)
        return content_without_fm.strip()

    def _parse_sections(self, content: str) -> Dict[str, str]:
        """Parse research sections from content.

        Returns:
            Dict with section names and content
        """
        sections = {}

        # Define section patterns for the 5 research skills
        section_patterns = {
            "system_research": r"##\s+1\.\s+System Research.*?(?=##\s+2\.|$)",
            "adversary_tradecraft": r"##\s+2\.\s+Adversary Tradecraft.*?(?=##\s+3\.|$)",
            "telemetry_mapping": r"##\s+3\.\s+Telemetry Mapping.*?(?=##\s+4\.|$)",
            "related_work": r"##\s+4\.\s+Related Work.*?(?=##\s+5\.|$)",
            "synthesis": r"##\s+5\.\s+Research Synthesis.*?(?=\n## (?!#)|$)",
        }

        for section_name, pattern in section_patterns.items():
            match = re.search(pattern, content, re.DOTALL | re.IGNORECASE)
            if match:
                sections[section_name] = match.group(0).strip()

        return sections


def parse_research_file(file_path: Path) -> Dict[str, Any]:
    """Convenience function to parse a research file."""
    parser = ResearchParser(file_path)
    return parser.parse()


class ResearchManager:
    """Manage research files and operations.

    Similar pattern to HuntManager but for research documents.
    Research files use R-XXXX IDs and are stored in research/ directory.
    """

    def __init__(self, research_dir: Optional[Path] = None) -> None:
        """Initialize research manager.

        Args:
            research_dir: Directory containing research files (default: ./research)
        """
        self.research_dir = Path(research_dir) if research_dir else Path.cwd() / "research"

        if not self.research_dir.exists():
            self.research_dir.mkdir(parents=True, exist_ok=True)

    def _find_all_research_files(self) -> List[Path]:
        """Find all research files (R-*.md).

        Returns:
            List of paths to research files
        """
        research_files: List[Path] = []

        # Find flat files (R-*.md)
        research_files.extend(self.research_dir.rglob("R-*.md"))

        return sorted(set(research_files))

    def get_next_research_id(self, prefix: str = "R-") -> str:
        """Calculate the next available research ID.

        Args:
            prefix: Research ID prefix (default: R-)

        Returns:
            Next research ID (e.g., R-0023)
        """
        research_files = self._find_all_research_files()

        if not research_files:
            return f"{prefix}0001"

        # Extract numbers from research IDs with matching prefix
        numbers = []
        pattern = re.compile(rf"^{re.escape(prefix)}(\d+)$")

        for research_file in research_files:
            filename_match = pattern.match(research_file.stem)
            if filename_match:
                numbers.append(int(filename_match.group(1)))
            try:
                research_data = parse_research_file(research_file)
                research_id = research_data.get("frontmatter", {}).get("research_id")

                if not isinstance(research_id, str):
                    continue

                match = pattern.match(research_id)
                if match:
                    numbers.append(int(match.group(1)))
            except Exception:
                continue

        if not numbers:
            return f"{prefix}0001"

        # Next number with zero-padding
        next_num = max(numbers) + 1
        return f"{prefix}{next_num:04d}"

    def list_research(
        self,
        status: Optional[str] = None,
        technique: Optional[str] = None,
        topic: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List all research documents with optional filters.

        Args:
            status: Filter by status (draft, in_progress, completed)
            technique: Filter by MITRE technique
            topic: Filter by topic (substring match)

        Returns:
            List of research metadata dicts
        """
        research_list = []

        for research_file in self._find_all_research_files():
            try:
                research_data = parse_research_file(research_file)
                frontmatter = research_data.get("frontmatter", {})

                # Apply filters
                if status and frontmatter.get("status") != status:
                    continue

                if technique:
                    techniques = frontmatter.get("mitre_techniques", [])
                    if technique not in techniques:
                        continue

                if topic:
                    research_topic = frontmatter.get("topic", "").lower()
                    if topic.lower() not in research_topic:
                        continue

                # Extract summary info
                research_list.append(
                    {
                        "research_id": frontmatter.get("research_id"),
                        "topic": frontmatter.get("topic"),
                        "status": frontmatter.get("status"),
                        "created_date": frontmatter.get("created_date"),
                        "depth": frontmatter.get("depth"),
                        "mitre_techniques": frontmatter.get("mitre_techniques", []),
                        "linked_hunts": frontmatter.get("linked_hunts", []),
                        "duration_minutes": frontmatter.get("duration_minutes"),
                        "total_cost_usd": frontmatter.get("total_cost_usd"),
                        "file_path": str(research_file),
                    }
                )

            except Exception:
                # Skip files that can't be parsed
                continue

        return research_list

    def get_research(self, research_id: str) -> Optional[Dict[str, Any]]:
        """Get a specific research document by ID.

        Args:
            research_id: Research ID (e.g., R-0001)

        Returns:
            Research data dict or None if not found
        """
        # Validate research ID format and prevent path traversal
        if not validate_research_id(research_id):
            return None

        # Try direct file
        research_file = self.research_dir / f"{research_id}.md"

        # Validate path is within research directory
        try:
            research_file.resolve().relative_to(self.research_dir.resolve())
        except (ValueError, OSError):
            return None

        if research_file.exists():
            return parse_research_file(research_file)

        # Try nested search
        research_files = list(self.research_dir.rglob(f"{research_id}.md"))
        if research_files:
            # Validate nested file is also within research directory (Python 3.8 compatible)
            nested_file = research_files[0]
            try:
                nested_file.resolve().relative_to(self.research_dir.resolve())
            except (ValueError, OSError):
                return None
            return parse_research_file(nested_file)

        return None

    def extract_research_context(self, research_doc: Dict[str, Any]) -> "ResearchContext":
        """Extract structured ResearchContext from a parsed research document.

        Args:
            research_doc: Parsed research doc from get_research()

        Returns:
            ResearchContext dataclass instance
        """
        from athf.agents.llm.hypothesis_generator import ResearchContext

        frontmatter = research_doc.get("frontmatter", {})
        sections = research_doc.get("sections", {})

        # Extract from frontmatter
        research_id = frontmatter.get("research_id", "")
        topic = frontmatter.get("topic", "")
        mitre_techniques = frontmatter.get("mitre_techniques", [])
        data_source_availability = frontmatter.get("data_source_availability", {})
        estimated_hunt_complexity = frontmatter.get("estimated_hunt_complexity", "unknown")

        # Extract from synthesis section
        synthesis = sections.get("synthesis", "")
        recommended_hypothesis = self._extract_markdown_blockquote(synthesis)
        gaps_identified = self._extract_markdown_list_under_heading(synthesis, "Gaps Identified")

        # Extract from adversary_tradecraft section
        adversary_section = sections.get("adversary_tradecraft", "")
        adversary_tradecraft_findings = self._extract_markdown_list_under_heading(adversary_section, "Key Findings")
        adversary_tradecraft_summary = self._extract_markdown_paragraph_under_heading(adversary_section, "Summary")

        # Extract from telemetry_mapping section (handles both "Key Findings" and "Key Fields")
        telemetry_section = sections.get("telemetry_mapping", "")
        telemetry_mapping_findings = self._extract_markdown_list_under_heading(telemetry_section, "Key Findings")
        if not telemetry_mapping_findings:
            telemetry_mapping_findings = self._extract_markdown_list_under_heading(telemetry_section, "Key Fields")
        telemetry_mapping_summary = self._extract_markdown_paragraph_under_heading(telemetry_section, "Summary")

        # Extract system research summary
        system_section = sections.get("system_research", "")
        system_research_summary = self._extract_markdown_paragraph_under_heading(system_section, "Summary")

        return ResearchContext(
            research_id=research_id,
            topic=topic,
            mitre_techniques=mitre_techniques,
            recommended_hypothesis=recommended_hypothesis,
            gaps_identified=gaps_identified,
            data_source_availability=data_source_availability,
            estimated_hunt_complexity=estimated_hunt_complexity,
            adversary_tradecraft_findings=adversary_tradecraft_findings,
            telemetry_mapping_findings=telemetry_mapping_findings,
            system_research_summary=system_research_summary,
            adversary_tradecraft_summary=adversary_tradecraft_summary,
            telemetry_mapping_summary=telemetry_mapping_summary,
        )

    def find_by_technique(self, technique_id: str) -> Optional[Dict[str, Any]]:
        """Find the most recent completed research document for a technique.

        Args:
            technique_id: MITRE ATT&CK technique ID (e.g., T1055)

        Returns:
            Parsed research doc or None if not found
        """
        matches = self.list_research(technique=technique_id, status="completed")

        if not matches:
            return None

        # Sort by created_date descending, pick most recent
        matches.sort(key=lambda r: r.get("created_date", ""), reverse=True)

        research_id = matches[0].get("research_id")
        if research_id:
            return self.get_research(research_id)

        return None

    @staticmethod
    def _extract_markdown_blockquote(text: str) -> Optional[str]:
        """Extract the first blockquote line from markdown text.

        Args:
            text: Markdown text to search

        Returns:
            Blockquote content without '> ' prefix, or None
        """
        for line in text.split("\n"):
            stripped = line.strip()
            if stripped.startswith("> "):
                return stripped[2:]
        return None

    @staticmethod
    def _extract_markdown_list_under_heading(text: str, heading: str) -> List[str]:
        """Extract bullet list items under a specific ### heading.

        Args:
            text: Markdown text to search
            heading: Heading text (without ### prefix)

        Returns:
            List of bullet item strings (without '- ' prefix)
        """
        items: List[str] = []
        in_section = False

        for line in text.split("\n"):
            stripped = line.strip()

            # Check for target heading
            if stripped.lower() == f"### {heading.lower()}" or stripped.lower() == f"### {heading}".lower():
                in_section = True
                continue

            # Stop at next heading
            if in_section and stripped.startswith("### "):
                break

            # Collect list items
            if in_section and stripped.startswith("- "):
                items.append(stripped[2:])

        return items

    @staticmethod
    def _extract_markdown_paragraph_under_heading(text: str, heading: str) -> str:
        """Extract the first paragraph under a specific ### heading.

        Args:
            text: Markdown text to search
            heading: Heading text (without ### prefix)

        Returns:
            Paragraph text, or empty string
        """
        in_section = False
        paragraph_lines: List[str] = []

        for line in text.split("\n"):
            stripped = line.strip()

            # Check for target heading
            if stripped.lower() == f"### {heading.lower()}" or stripped.lower() == f"### {heading}".lower():
                in_section = True
                continue

            # Stop at next heading
            if in_section and stripped.startswith("### "):
                break

            if in_section:
                if stripped:
                    paragraph_lines.append(stripped)
                elif paragraph_lines:
                    # First empty line after content ends the paragraph
                    break

        return " ".join(paragraph_lines)

    def search_research(self, query: str) -> List[Dict[str, Any]]:
        """Full-text search across research documents.

        Args:
            query: Search query string

        Returns:
            List of matching research documents
        """
        results = []
        query_lower = query.lower()

        for research_file in self._find_all_research_files():
            try:
                with open(research_file, "r", encoding="utf-8") as f:
                    content = f.read()

                if query_lower in content.lower():
                    research_data = parse_research_file(research_file)
                    frontmatter = research_data.get("frontmatter", {})

                    results.append(
                        {
                            "research_id": frontmatter.get("research_id"),
                            "topic": frontmatter.get("topic"),
                            "status": frontmatter.get("status"),
                            "file_path": str(research_file),
                        }
                    )

            except Exception:
                continue

        return results

    def link_hunt_to_research(self, research_id: str, hunt_id: str) -> bool:
        """Link a hunt to its source research.

        Updates the research document's linked_hunts field.

        Args:
            research_id: Research ID (e.g., R-0001)
            hunt_id: Hunt ID to link (e.g., H-0001)

        Returns:
            True if successful, False otherwise
        """
        research_data = self.get_research(research_id)
        if not research_data:
            return False

        file_path = Path(research_data["file_path"])

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()

            # Parse frontmatter
            frontmatter = research_data.get("frontmatter", {})
            linked_hunts = frontmatter.get("linked_hunts", [])

            # Add hunt if not already linked
            if hunt_id not in linked_hunts:
                linked_hunts.append(hunt_id)

                # Update the YAML frontmatter
                # Find and replace linked_hunts line
                if "linked_hunts:" in content:
                    # Replace existing linked_hunts
                    pattern = r"linked_hunts:.*?(?=\n[a-z_]+:|---)"
                    replacement = f"linked_hunts: {linked_hunts}\n"
                    content = re.sub(pattern, replacement, content, flags=re.DOTALL)
                else:
                    # Add linked_hunts before closing ---
                    pattern = r"\n---\s*\n"
                    replacement = f"\nlinked_hunts: {linked_hunts}\n---\n"
                    content = re.sub(pattern, replacement, content, count=1)

                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(content)

            return True

        except Exception:
            return False

    def append_hypothesis(
        self,
        research_id: str,
        hypothesis: str,
        mitre_techniques: Optional[List[str]] = None,
        data_sources: Optional[List[str]] = None,
        justification: Optional[str] = None,
        expected_observables: Optional[List[str]] = None,
        known_false_positives: Optional[List[str]] = None,
        time_range_suggestion: Optional[str] = None,
    ) -> Optional[Path]:
        """Append a generated hypothesis to a research document.

        Adds (or replaces) a ``## Generated Hypothesis`` section at the end of
        the markdown body, and records ``generated_hypothesis`` metadata in the
        YAML frontmatter for quick lookup. Idempotent: re-running with new
        content overwrites the prior section in place.

        Args:
            research_id: Research ID (e.g., R-0001)
            hypothesis: Hypothesis statement
            mitre_techniques: Linked MITRE ATT&CK techniques
            data_sources: Suggested data sources
            justification: Reasoning the hypothesis is worth hunting
            expected_observables: What we expect to see in telemetry
            known_false_positives: Common benign patterns
            time_range_suggestion: Recommended hunt time window

        Returns:
            Path to the updated file, or None if research_id not found.
        """
        research_data = self.get_research(research_id)
        if not research_data:
            return None

        file_path = Path(research_data["file_path"])

        # Probe readability before rewriting: the parsed copy already lives in
        # research_data, so the content itself is not needed here.
        try:
            with open(file_path, "r", encoding="utf-8"):
                pass
        except OSError:
            return None

        # Update frontmatter with structured hypothesis metadata
        new_frontmatter = dict(research_data.get("frontmatter", {}))
        new_frontmatter["generated_hypothesis"] = {
            "hypothesis": hypothesis,
            "mitre_techniques": list(mitre_techniques or []),
            "data_sources": list(data_sources or []),
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

        body = research_data.get("content", "")
        body = self._strip_generated_hypothesis_section(body)
        body = body.rstrip()

        section_lines: List[str] = ["", "", "## Generated Hypothesis", "", f"> {hypothesis}", ""]
        if justification:
            section_lines.extend(["**Justification:**", "", justification, ""])
        if mitre_techniques:
            section_lines.append("**MITRE Techniques:** " + ", ".join(mitre_techniques))
            section_lines.append("")
        if data_sources:
            section_lines.append("**Data Sources:** " + ", ".join(data_sources))
            section_lines.append("")
        if expected_observables:
            section_lines.append("**Expected Observables:**")
            section_lines.append("")
            section_lines.extend(f"- {item}" for item in expected_observables)
            section_lines.append("")
        if known_false_positives:
            section_lines.append("**Known False Positives:**")
            section_lines.append("")
            section_lines.extend(f"- {item}" for item in known_false_positives)
            section_lines.append("")
        if time_range_suggestion:
            section_lines.append(f"**Time Range:** {time_range_suggestion}")
            section_lines.append("")

        new_body = body + "\n".join(section_lines).rstrip() + "\n"

        yaml_content = yaml.dump(new_frontmatter, default_flow_style=False, sort_keys=False)
        new_content = f"---\n{yaml_content}---\n\n{new_body}"

        try:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(new_content)
        except OSError:
            return None

        return file_path

    @staticmethod
    def _strip_generated_hypothesis_section(body: str) -> str:
        """Remove an existing ``## Generated Hypothesis`` section if present.

        Args:
            body: Markdown body (after frontmatter)

        Returns:
            Body with the section removed (everything from the heading through
            the next ``## `` heading or end of document).
        """
        pattern = re.compile(
            r"\n##\s+Generated\s+Hypothesis\b.*?(?=\n##\s+(?!#)|\Z)",
            re.DOTALL | re.IGNORECASE,
        )
        return pattern.sub("", body)

    def create_research_file(
        self,
        research_id: str,
        topic: str,
        content: str,
        frontmatter: Dict[str, Any],
    ) -> Path:
        """Create a new research file.

        Args:
            research_id: Research ID (e.g., R-0001)
            topic: Research topic
            content: Markdown content
            frontmatter: YAML frontmatter dict

        Returns:
            Path to created file
        """
        # Ensure topic is in frontmatter. The ID may advance below if another
        # process has already claimed the requested filename.
        frontmatter["topic"] = topic
        frontmatter.setdefault("created_date", datetime.now().strftime("%Y-%m-%d"))
        frontmatter.setdefault("status", "completed")

        candidate_id = research_id
        for _ in range(50):
            frontmatter["research_id"] = candidate_id
            yaml_content = yaml.dump(frontmatter, default_flow_style=False, sort_keys=False)
            candidate_content = re.sub(
                rf"^#\s+{re.escape(research_id)}:",
                f"# {candidate_id}:",
                content,
                count=1,
                flags=re.MULTILINE,
            )
            file_content = f"---\n{yaml_content}---\n\n{candidate_content}"
            file_path = self.research_dir / f"{candidate_id}.md"

            try:
                file_path.resolve().relative_to(self.research_dir.resolve())
            except (ValueError, OSError) as e:
                raise ValueError(f"Invalid research file path: {e}") from e

            try:
                handle = open(file_path, "x", encoding="utf-8")
            except FileExistsError:
                candidate_id = self.get_next_research_id()
                continue
            # Only a file this call created may be removed on a failed write.
            try:
                with handle:
                    handle.write(file_content)
            except BaseException:
                file_path.unlink(missing_ok=True)
                raise
            return file_path

        raise RuntimeError("Could not allocate a unique research ID after 50 attempts")

    def calculate_stats(self) -> Dict[str, Any]:
        """Calculate research program statistics.

        Returns:
            Dict with counts, costs, and other metrics
        """
        research_list = self.list_research()

        if not research_list:
            return {
                "total_research": 0,
                "completed_research": 0,
                "total_cost_usd": 0.0,
                "total_duration_minutes": 0,
                "avg_duration_minutes": 0.0,
                "by_status": {},
                "total_linked_hunts": 0,
            }

        total_research = len(research_list)
        completed_research = len([r for r in research_list if r.get("status") == "completed"])

        total_cost = sum(r.get("total_cost_usd", 0) or 0 for r in research_list)
        total_duration = sum(r.get("duration_minutes", 0) or 0 for r in research_list)
        avg_duration = total_duration / total_research if total_research > 0 else 0.0

        # Count by status
        by_status: Dict[str, int] = {}
        for research in research_list:
            status = research.get("status", "unknown")
            by_status[status] = by_status.get(status, 0) + 1

        # Count linked hunts
        total_linked_hunts = sum(len(r.get("linked_hunts", [])) for r in research_list)

        return {
            "total_research": total_research,
            "completed_research": completed_research,
            "total_cost_usd": round(total_cost, 4),
            "total_duration_minutes": total_duration,
            "avg_duration_minutes": round(avg_duration, 1),
            "by_status": by_status,
            "total_linked_hunts": total_linked_hunts,
        }
