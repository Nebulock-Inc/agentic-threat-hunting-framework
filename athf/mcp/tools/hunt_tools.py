"""Hunt management MCP tools."""

from typing import Optional

from athf.mcp.server import get_workspace, _json_result


def register_hunt_tools(mcp: "FastMCP") -> None:  # type: ignore[name-defined]  # noqa: F821
    """Register all hunt-related MCP tools."""

    @mcp.tool(
        name="athf_hunt_list",
        description=(
            "List threat hunts with optional filters. "
            "Returns hunt metadata including ID, title, status, hunt_type, technique, tactic, and platform. "
            "hunt_type filter accepts hypothesis, baseline, model-assisted, or uncategorized."
        ),
    )
    def hunt_list(
        status: Optional[str] = None,
        tactic: Optional[str] = None,
        technique: Optional[str] = None,
        platform: Optional[str] = None,
        hunt_type: Optional[str] = None,
    ) -> str:
        from athf.core.hunt_manager import HuntManager
        from athf.core.hunt_types import HUNT_TYPES, UNCATEGORIZED_LABEL, normalize_hunt_type

        if hunt_type is not None and hunt_type != UNCATEGORIZED_LABEL:
            canonical = normalize_hunt_type(hunt_type)
            if canonical is None:
                return _json_result(
                    {"error": f"Unknown hunt_type: {hunt_type!r}. Expected one of: {', '.join(HUNT_TYPES)}, {UNCATEGORIZED_LABEL}"}
                )
            hunt_type = canonical

        workspace = get_workspace()
        manager = HuntManager(hunts_dir=workspace / "hunts")
        hunts = manager.list_hunts(
            status=status, tactic=tactic, technique=technique, platform=platform, hunt_type=hunt_type
        )
        return _json_result({"count": len(hunts), "hunts": hunts})

    @mcp.tool(
        name="athf_hunt_search",
        description="Full-text search across all hunt files. Returns matching hunts with relevance context.",
    )
    def hunt_search(query: str) -> str:
        from athf.core.hunt_manager import HuntManager

        workspace = get_workspace()
        manager = HuntManager(hunts_dir=workspace / "hunts")
        results = manager.search_hunts(query)
        return _json_result({"count": len(results), "results": results})

    @mcp.tool(
        name="athf_hunt_get",
        description="Get full details of a specific hunt by ID (e.g., H-0001). Returns frontmatter, content, and LOCK sections.",
    )
    def hunt_get(hunt_id: str) -> str:
        from athf.core.hunt_manager import HuntManager

        workspace = get_workspace()
        manager = HuntManager(hunts_dir=workspace / "hunts")
        hunt = manager.get_hunt(hunt_id)
        if hunt is None:
            return _json_result({"error": f"Hunt not found: {hunt_id}"})
        return _json_result(hunt)

    @mcp.tool(
        name="athf_hunt_stats",
        description=(
            "Get hunt statistics: total hunts, true/false positive counts, success rate, and a "
            "by_hunt_type breakdown. Pass `by` (hunt_type, status, platform, tactic, technique, environment) "
            "and optionally `status` to get counts/percentages grouped by that field instead."
        ),
    )
    def hunt_stats(by: Optional[str] = None, status: Optional[str] = None) -> str:
        from athf.core.hunt_manager import HuntManager

        workspace = get_workspace()
        manager = HuntManager(hunts_dir=workspace / "hunts")
        if by or status:
            try:
                return _json_result(manager.calculate_breakdown(by=by or "hunt_type", status=status))
            except ValueError as exc:
                return _json_result({"error": str(exc)})
        stats = manager.calculate_stats()
        return _json_result(stats)

    @mcp.tool(
        name="athf_hunt_coverage",
        description=(
            "Analyze MITRE ATT&CK coverage across all hunts. "
            "Optionally filter by tactic (e.g., 'credential-access'). "
            "Returns covered techniques, gaps, and coverage percentage."
        ),
    )
    def hunt_coverage(tactic: Optional[str] = None) -> str:
        from athf.core.hunt_manager import HuntManager

        workspace = get_workspace()
        manager = HuntManager(hunts_dir=workspace / "hunts")
        coverage = manager.calculate_attack_coverage()

        if tactic:
            tactic_lower = tactic.lower().replace(" ", "-")
            tactic_data = coverage.get("by_tactic", {}).get(tactic_lower)
            if tactic_data is None:
                return _json_result({"error": f"Unknown tactic: {tactic}"})
            return _json_result({"tactic": tactic_lower, **tactic_data})

        return _json_result(coverage)

    @mcp.tool(
        name="athf_hunt_validate",
        description=(
            "Validate a hunt file's structure and YAML frontmatter. Returns validation errors if any, "
            "plus non-blocking warnings (e.g. missing hunt_type)."
        ),
    )
    def hunt_validate(hunt_id: str) -> str:
        from athf.core.hunt_parser import hunt_file_warnings, validate_hunt_file

        workspace = get_workspace()
        from athf.core.hunt_manager import HuntManager

        manager = HuntManager(hunts_dir=workspace / "hunts")
        hunt_file = manager.find_hunt_file(hunt_id)
        if hunt_file is None:
            return _json_result({"valid": False, "error": f"Hunt not found: {hunt_id}"})

        is_valid, errors = validate_hunt_file(hunt_file, workspace_root=workspace)
        warnings = hunt_file_warnings(hunt_file, workspace_root=workspace)
        return _json_result({"valid": is_valid, "hunt_id": hunt_id, "errors": errors, "warnings": warnings})

    @mcp.tool(
        name="athf_hunt_new",
        description=(
            "Create a new hunt file with LOCK structure. "
            "Requires at minimum a title and MITRE technique ID (e.g., T1003.001). "
            "Returns the created hunt ID and file path."
        ),
    )
    def hunt_new(
        title: str,
        technique: str,
        tactic: Optional[str] = None,
        platform: Optional[str] = None,
        data_source: Optional[str] = None,
        hypothesis: Optional[str] = None,
        threat_context: Optional[str] = None,
        actor: Optional[str] = None,
        behavior: Optional[str] = None,
        location: Optional[str] = None,
        evidence: Optional[str] = None,
        hunter: Optional[str] = None,
        research_id: Optional[str] = None,
        technology_domain: Optional[str] = None,
        data_sources_available: Optional[bool] = None,
    ) -> str:
        from athf.core.hunt_manager import HuntManager
        from athf.core.metrics_vocabulary import TECHNOLOGY_DOMAINS, infer_technology_domain
        from athf.core.template_engine import render_hunt_template
        from athf.core.verdicts import UNFILLED_HUNTER

        workspace = get_workspace()
        manager = HuntManager(hunts_dir=workspace / "hunts")
        hunt_id = manager.get_next_hunt_id()

        tactics_list = [tactic] if tactic else None
        platform_list = [platform] if platform else None
        data_source_list = [data_source] if data_source else None

        if technology_domain and technology_domain not in TECHNOLOGY_DOMAINS:
            return _json_result({
                "error": f"Invalid technology_domain {technology_domain!r}; expected one of {list(TECHNOLOGY_DOMAINS)}"
            })
        if not technology_domain and platform_list:
            technology_domain = infer_technology_domain(platform_list)

        content = render_hunt_template(
            hunt_id=hunt_id,
            title=title,
            technique=technique,
            tactics=tactics_list,
            platform=platform_list,
            data_sources=data_source_list,
            hypothesis=hypothesis,
            threat_context=threat_context,
            actor=actor,
            behavior=behavior,
            location=location,
            evidence=evidence,
            hunter=hunter or UNFILLED_HUNTER,
            workspace_root=workspace,
            spawned_from=research_id,
            technology_domain=technology_domain,
            data_sources_available=data_sources_available,
        )

        from datetime import datetime

        now = datetime.now()
        quarter = f"Q{(now.month - 1) // 3 + 1}"
        hunt_dir = workspace / "hunts" / "production" / str(now.year) / quarter
        hunt_dir.mkdir(parents=True, exist_ok=True)
        hunt_file = hunt_dir / f"{hunt_id}.md"

        # Atomic exclusive create to prevent TOCTOU race
        try:
            with open(str(hunt_file), "x", encoding="utf-8") as fh:
                fh.write(content)
        except FileExistsError:
            return _json_result({"error": f"Hunt file already exists: {hunt_file}"})

        return _json_result({
            "hunt_id": hunt_id,
            "file_path": str(hunt_file),
            "title": title,
            "technique": technique,
        })
