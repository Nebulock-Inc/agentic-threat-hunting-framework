# Changelog

All notable changes to the Agentic Threat Hunting Framework (ATHF) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.25.0] - 2026-12-01

### Added
- **Hunt metrics gap tracking.** Hunts carry six metrics fields: `technology_domain`, `hunt_type`, `data_sources_available`, and once `status: completed`, `completed_date`, `output_type` and `output_criticality`. `athf hunt new` writes all six (`--technology-domain`, `--data-sources-available`). The new `athf hunt scorecard gaps` command reports missing or out-of-vocabulary values across a portfolio as a table, JSON or CSV for backfilling. `--strict` and `--min-completion` make it usable as a CI gate. Existing hunts still validate; missing fields are reported as gaps, not errors ([#78](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/pull/78)).

### Security
- **Workspace hunt templates can no longer run code.** `athf hunt new` and the MCP `athf_hunt_new` tool rendered `templates/HUNT_TEMPLATE.j2` with an unsandboxed Jinja2 environment, so a template committed to a shared hunt repository could run arbitrary commands as the hunter (for example through `cycler.__init__.__globals__.os`). Templates now render in an immutable Jinja2 sandbox. A template that reaches for Python internals is refused with `TemplateSecurityError` and nothing executes. Ordinary custom templates render as before. The MCP tool now loads the template from the resolved workspace instead of the server's working directory ([#80](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/pull/80)). **Upgrade if you create hunts in workspaces other people can commit to.**
- **Automation daemon hardened** (repository tooling under `automation/`, not part of the package). Only issues and PR review comments from accounts with write access reach the agent. The agent runs in an isolated container with no host secrets and no network access except a key-holding Anthropic API proxy. The host checks the agent's commits before pushing them. Releases now publish through a `pypi` environment that requires a reviewer ([#80](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/pull/80)).

### Fixed
- **Hunt frontmatter stays valid YAML.** Titles, hunter names and list fields (`platform`, `tactics`, `data_sources`, `techniques`) are quoted on render, so colons, commas, quotes and backslashes no longer change or break the parsed values. Workspace template snapshots from older `athf init` runs get the fix too ([#73](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/pull/73), [#74](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/pull/74)).
- **Docker image builds again.** The Dockerfile no longer copies the removed `requirements.txt` ([#71](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/pull/71)).

## [0.24.0] - 2026-10-21

### Security
- **Cap `litellm` below the compromised 1.107.0 release.** All three `litellm` extras (`litellm`, `llm`, `all`) are now pinned `>=1.30.0,<1.107.0`. LiteLLM 1.107.0 (PyPI and Docker) shipped malware that steals cloud credentials, AI provider keys, and SSH/GPG keys on any Python startup, plus a persistent RCE backdoor. The previous unbounded floors could resolve the compromised release on a fresh install. Ceiling follows the existing bounded-range convention used for `mcp[cli]`.

## [0.23.0] - 2026-10-02

### Added
- **Five-verdict ladder with evidence & provenance gate** — [#57](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/pull/57). Hunt `findings` / `ruled_out` entries now carry an explicit `verdict` from a controlled vocabulary: `confirmed`, `suspected`, `attempted_not_vulnerable`, `benign`, `inconclusive`.
  - **Evidence gate:** `verdict: confirmed` requires a `confirmation` mapping with a supported `method`, a `produced_by` producer declared in the workspace-root `.athfconfig.yaml` whose capabilities include that method and reach beyond query-only access, an `attested_by` naming a person distinct from the producer, and a non-empty `detail`. Telemetry in `evidence` alone — or a query-only producer — caps an entry at `suspected`.
  - **Routing rule:** `attempted_not_vulnerable`, `benign`, and `inconclusive` must live in `ruled_out`, never in `findings`; `attempted_not_vulnerable` entries must name the control that held.
  - Validation reads the producer registry from the **workspace root** (threaded via a new `workspace_root` parameter on `validate_hunt_file()` / `hunt_file_warnings()` / `HuntParser`), closing a validation/aggregation divergence where a nested `hunts/` directory could self-authorize a `confirmed` producer that workspace aggregation never credited.
  - `athf hunt stats` and `athf metrics` surface verdict tallies and precision pairs; MCP `athf_hunt_validate` returns warnings alongside errors.

### Fixed
- **GATES skill routing, prerequisites, and de-identified examples** — [#67](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/pull/67).

## [0.21.0] - 2026-09-24

### Added
- **Hunt categories (`hunt_type`)** — closes [#60](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/issues/60). New controlled-vocabulary frontmatter field `hunt_type: hypothesis | baseline | model-assisted` (`athf/core/hunt_types.py`) so hunt-program mix can be reported deterministically instead of grepping titles.
  - `athf hunt new --hunt-type <value>` populates it (defaults to `hypothesis`; interactive mode prompts). Bundled Jinja2 template, `HUNT_LOCK.md`, and `athf init` templates carry the field.
  - `athf hunt stats` gains `--by <hunt_type|status|platform|tactic|technique|environment>`, `--status`, `--directory`, and `--output table|json|yaml` (`--format` accepted as alias). Default view now includes a "Hunts by type" table; JSON output carries `by_hunt_type`. Hunts without a valid `hunt_type` are counted as `uncategorized`.
  - `athf hunt list` shows a `Type` column and accepts `--hunt-type <value|uncategorized>`.
  - `athf hunt validate` now prints **non-blocking warnings** (exit code unchanged) — first use: missing/unknown `hunt_type` on legacy hunts. `HuntParser.warnings()` / `hunt_file_warnings()` added.
  - `athf metrics summary` rollups include `by_hunt_type`; the table view renders it alongside platform/tactic.
  - MCP: `athf_hunt_list` accepts `hunt_type`; `athf_hunt_stats` accepts `by`/`status`; `athf_hunt_validate` returns `warnings`.
  - `HuntManager.calculate_breakdown()` is the shared aggregation; `HuntManager.list_hunts()` summaries and `athf hunt export` include `hunt_type`.
  - Bundled example hunts backfilled with `hunt_type: hypothesis`.
- **Envelope-reduction response contract** — formal spec at [docs/envelope-reduction-contract.md](envelope-reduction-contract.md) describing the canonical shape MCP tools and CLI commands use to keep tool-result payloads off the cached prefix. Core fields: `preview`, `path`, `persisted`, `byte_count`, plus a producer-defined `metadata` extension. Two persistence gates: parent-artifact (e.g. `research_id` → write to that artifact) or byte-threshold (default 2048 bytes → write to scratch dir).
- `athf.core.envelope.build_envelope()` — reference Python implementation. Accepts a payload plus gate parameters and returns a contract-compliant dict. Idempotent; emits absolute paths.
- `tests/core/test_envelope.py` — full coverage of both gates, the threshold boundary, metadata pass-through, error cases, and idempotent absolute-path output.

### Changed
- **BREAKING: minimum supported Python is now 3.11** (`requires-python` raised from `>=3.8`). `pip install 'agentic-threat-hunting-framework[attack]'` could never resolve on 3.8–3.10: the `attack` extra requires `mitreattack-python>=5.0.0`, which declares `Requires-Python >=3.11`. No pin recovers 3.8/3.9 — the `MitreAttackData` API that `athf/core/attack_matrix.py` imports does not exist in the versions those interpreters can install. CI, mypy, and Black targets move to 3.11–3.13 to match. Users on 3.10 or older must upgrade; 3.8 and 3.9 are already EOL.
- `athf_agent_run_hypothesis` MCP response (PR #30 shape) now carries the contract's core fields (`preview`, `path`, `byte_count`) **in addition to** its existing fields (`research_id`, `file_path`, `hypothesis_preview`, `mitre_techniques`, `data_sources`, `persisted`, `metadata`). PR #30's regression test (`tests/core/test_research_manager_hypothesis.py`) passes unchanged. The shape is now described as a strict superset of the contract.

### Notes
- **Existing workspaces:** `athf init` snapshots the hunt template into `templates/HUNT_TEMPLATE.j2`, and that local copy overrides the bundled one. `athf hunt new` injects `hunt_type` into the frontmatter even when that snapshot predates the field, so no template edit is needed. Hunts created before this release show a validate warning until `hunt_type` is backfilled; `athf hunt list --hunt-type uncategorized` lists them.
- The contract names the field shape, not the location of the bytes. Each producer picks its own env var for its scratch dir (this repo uses the existing `ATHF_HUNTS_DIR`; vault-side data-source query CLIs in vault plugins adopt their own `ATHF_QUERY_RESULTS_DIR` separately).

## [0.14.0] - 2026-05-22

### Added
- **Hypothesis persistence on research docs** — `athf_agent_run_hypothesis` MCP tool now appends generated hypotheses directly onto the source `R-XXXX` research document under a `## Generated Hypothesis` section, with structured metadata in the YAML frontmatter (`generated_hypothesis: { hypothesis, mitre_techniques, data_sources, generated_at }`). When a `research_id` is supplied, the MCP response collapses to a preview-only payload (`research_id`, `file_path`, `mitre_techniques`, `data_sources`, ~200-char preview), reducing inline payload size and helping prevent autocompact thrash on long hunt orchestration conversations.
- `ResearchManager.append_hypothesis()` — idempotent helper that creates or replaces the `## Generated Hypothesis` section and updates frontmatter.

### Changed
- `athf_agent_run_hypothesis` MCP response now includes a `persisted` boolean. Without `research_id`, behavior is unchanged (full inline payload, `persisted=false`). With a valid `research_id`, the hypothesis is written to disk and only a preview is returned (`persisted=true`).

### Notes
- Hunt orchestration conversations are sensitive to large LLM-emitted artifacts. Smaller models with tighter effective working windows (e.g. Haiku-class) can autocompact-thrash when an inline hypothesis is followed by tool calls that re-include it. This release moves the hypothesis to disk so subsequent turns reference it by ID. For hunt orchestration over MCP, prefer Sonnet-class models when available; the persistence pattern reduces the dependency.

## [0.11.0] - Unreleased

### Added
- **MCP Server** — Expose ATHF operations as MCP tools for AI assistants (Claude Code, Copilot, Cursor)
  - 14 tools: hunt list/search/get/stats/coverage/validate/new, similar, context, research list/view/search/stats, investigate list/search, agent hypothesis/researcher
  - `athf mcp serve` CLI command and `athf-mcp` standalone entry point
  - Auto-detect workspace from cwd or `ATHF_WORKSPACE` env var
  - Install with: `pip install 'athf[mcp]'`
- **ATT&CK STIX Integration** — Replace hardcoded ATT&CK dictionary with live STIX data via `mitreattack-python`
  - Provider abstraction: `StixProvider` (835+ techniques with full metadata) and `FallbackProvider` (hardcoded v14)
  - Auto-selects STIX when `mitreattack-python` is installed and data is cached; graceful fallback otherwise
  - New CLI commands: `athf attack update`, `athf attack status`, `athf attack lookup`, `athf attack techniques`
  - Technique metadata: platforms, data sources, tactics, sub-techniques, descriptions, URLs
  - STIX cache: configurable via `ATHF_STIX_CACHE` env var, workspace-local, or `~/.athf/stix-data/`
  - Fully backward compatible — existing `ATTACK_TACTICS`, `TOTAL_TECHNIQUES`, and all functions work identically
  - Install with: `pip install 'athf[attack]'`

## [0.10.0] - 2026-03-16

### Added
- **Model-agnostic LLM provider abstraction** — Replace hardcoded AWS Bedrock with support for Claude, GPT, Gemini, Ollama, and any OpenAI-compatible endpoint
  - `athf/core/llm_provider.py` with 4 providers (LiteLLM, Bedrock, Ollama, OpenAI-compatible)
  - Auto-detection from environment variables with layered config resolution
  - Cost tracker with fuzzy model name matching (`athf/core/cost_tracker.py`)
  - Validation-retry loop for agent self-correction on malformed LLM output
- **Parallel research** — Skills 1-4 run concurrently via ThreadPoolExecutor (~4x faster)

### Changed
- Updated docs (CLI_REFERENCE, DOCKER.md, docker-compose.yml) for multi-provider support
- All agent code now uses provider abstraction instead of direct Bedrock calls

## [0.7.1] - 2026-02-06

### Fixed
- **Documentation Links** - Fixed invalid `athf/data/` path prefixes in AGENTS.md ([#9](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/issues/9))
  - Removed 11 incorrect path references
  - All documentation links now point to correct repository structure
- **Environment Directory Filtering** - Added directory filtering for hunt management ([#8](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/issues/8))
  - `athf hunt list` now displays environment column (test/production)
  - Added `--directory` filter option to `athf hunt list` command
  - Added `--directory` filter option to `athf hunt search` command
  - Updated CLI documentation in CLI_REFERENCE.md and README.md

## [0.6.0] - 2026-01-27

### Added
- **Investigation Auto-Linking** - Automatic investigation frontmatter update when promoting to hunt ([#7](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/issues/7))
  - `athf investigate promote` now automatically adds hunt ID to investigation's `related_hunts` field
  - Provides visibility into which investigations have been promoted
  - Prevents duplicate hunt IDs with duplicate check logic
  - Graceful error handling with warning messages if frontmatter update fails
- **Path Validation** - Enhanced security for file operations
  - Added path traversal protection in investigation commands (new, validate, promote)
  - Validates all file paths are within expected directories before operations

### Fixed
- **Version Reporting** - Corrected version display ([#6](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/issues/6))
  - Fixed `athf --version` showing 0.4.0 instead of current release version
  - Updated `athf/__version__.py` to accurately reflect release version

## [0.5.2] - 2026-01-XX

### Fixed
- Documentation corrections for CLI parameters

## [0.4.0] - 2026-01-14

### Added
- **Splunk Integration** - Native Splunk data source support
  - `athf commands/splunk.py` - Splunk CLI command for query execution
  - `athf/core/splunk_client.py` - Splunk REST API client
  - Optional dependencies in pyproject.toml: `splunk = ["requests>=2.25.0"]`
  - Integration quickstart guide at `integrations/quickstart/splunk.md`
- **Documentation Expansion** - Comprehensive CLI reference and user guides
  - CLI_REFERENCE.md expanded by +530 lines with complete command documentation
  - Enhanced getting-started.md with improved onboarding workflow
  - Improved level4-agentic-workflows.md with agent orchestration patterns
  - Enhanced maturity-model.md with +70 lines of maturity progression guidance
- **Workspace Structure** - Standard directory initialization
  - docs/, hunts/, integrations/, knowledge/, prompts/, templates/ directories
  - environment.md template for documenting data sources and tech stack

### Changed
- **AGENTS.md** - Updated AI assistant instructions with Splunk integration context
- **CLI Enhancements** - Improved command structure and error handling
- **Template Engine** - Enhanced template rendering capabilities
- **Web Search** - Updated Tavily integration for research workflows

### Removed
- **Testing Infrastructure** - Removed testing/ directory (8 files)
  - Consolidated testing approach for cleaner repository structure
  - Files removed: AGENTS.md, PRESENTATION_OUTLINE.md, README.md, TEST-SUMMARY.md, TESTING.md
  - Scripts removed: test-fresh-install.sh, test-local.sh, test-quick.sh

## [0.3.1] - 2026-01-13

### Fixed
- **Packaging Bug** - Fixed `ModuleNotFoundError: No module named 'athf.agents'` when installing via pip/pipx
  - Added missing packages to `pyproject.toml`: `athf.agents`, `athf.agents.llm`
  - Packages list now includes all subdirectories: athf, athf.agents, athf.agents.llm, athf.commands, athf.core, athf.data, athf.utils
  - Verified wheel build includes all agent module files

## [0.3.0] - 2026-01-11

### Added
- **Agent Framework** - Autonomous agents for threat hunting workflows
  - `athf.agents` - Base agent framework and orchestration
  - `athf.agents.llm` - LLM-powered agents (hypothesis generation, research, finding analysis)
  - Agent orchestration with task delegation and result aggregation
- **Research Workflow** - Pre-hunt research and investigation (`athf research`)
- **Drift Detection** - Behavioral anomaly detection infrastructure (`athf drift`)
- **Signal Investigation** - Low-fidelity pattern scoring and investigation (`athf signals`)

### Changed
- CLI refactored to support agent-based workflows
- Enhanced hunt creation with agent-generated hypotheses

## [0.2.2] - 2024-12-17

### Fixed
- Type errors in `athf/core/attack_matrix.py` (added TypedDict for proper mypy checking)
- Python 3.8 compatibility: `list[str]` → `List[str]` in `athf/core/attack_matrix.py`
- Python 3.8 compatibility: `tuple[...]` → `Tuple[...]` in `athf/core/investigation_parser.py`
- Python 3.8 compatibility: `tuple[...]`, `list[str]` → `Tuple[...]`, `List[str]` in `athf/commands/investigate.py`
- Python 3.8 compatibility: `set[str]` → `Set[str]` in `athf/core/hunt_manager.py`
- Python 3.8 compatibility: `int | str` → `Union[int, str]` in `athf/commands/env.py`
- Windows UTF-8 encoding errors in `athf/commands/context.py` (3 instances) and `athf/commands/similar.py` (2 instances)
- Test assertion errors in `tests/commands/test_env.py` for env info and activate commands
- Mypy unused-ignore errors in `athf/commands/similar.py` (sklearn imports handled by --ignore-missing-imports flag)
- CI/CD pipeline errors blocking builds on Python 3.8-3.12 across all platforms

## [0.2.1] - 2024-12-17

### Fixed
- Type errors in `athf/core/attack_matrix.py` (added TypedDict for proper mypy checking)
- Python 3.8 compatibility: `list[str]` → `List[str]` in `athf/core/attack_matrix.py`
- Python 3.8 compatibility: `tuple[...]` → `Tuple[...]` in `athf/core/investigation_parser.py`
- Python 3.8 compatibility: `tuple[...]`, `list[str]` → `Tuple[...]`, `List[str]` in `athf/commands/investigate.py`
- Python 3.8 compatibility: `set[str]` → `Set[str]` in `athf/core/hunt_manager.py`
- Python 3.8 compatibility: `int | str` → `Union[int, str]` in `athf/commands/env.py`
- Windows UTF-8 encoding errors in `athf/commands/context.py` (3 instances) and `athf/commands/similar.py` (2 instances)
- Test assertion errors in `tests/commands/test_env.py` for env info and activate commands
- Mypy unused-ignore errors in `athf/commands/similar.py` (sklearn imports handled by --ignore-missing-imports flag)
- CI/CD pipeline errors blocking builds on Python 3.8-3.12 across all platforms

## [0.2.0] - 2024-12-17

### Added
- **CLI Commands**
  - `athf context` - AI-optimized context loading (replaces ~5 Read operations, 75% token savings)
  - `athf env` - Environment setup and management (setup, info, activate, clean)
  - `athf investigate` - Investigation workflow for exploratory work (separate from hunt metrics)
  - `athf similar` - Semantic search for similar hunts using scikit-learn embeddings
- **Core Modules**
  - `athf/core/attack_matrix.py` - MITRE ATT&CK coverage tracking and analysis
  - `athf/core/investigation_parser.py` - Parser for I-XXXX investigation files
- **Testing Infrastructure**
  - Comprehensive test suite for all new commands (tests/commands/)
  - Command-specific test modules (test_context.py, test_env.py, test_similar.py)
  - Integration tests for multi-command workflows
- **Rich Content CLI Flags**
  - `--hypothesis`, `--threat-context`, `--actor`, `--behavior`, `--location`, `--evidence`
  - Enable fully-populated hunt files via single CLI command
  - AI-friendly one-liner hunt creation without manual editing

### Changed
- Enhanced `athf hunt` command with investigation integration
- Updated CLI help system with improved command descriptions
- Improved context bundling for AI workflows (structured JSON/YAML output)
- Updated documentation to reflect new commands and workflows

### Fixed
- Python 3.8 compatibility issues
- Testing framework stability improvements

## [0.1.0] - 2024-12-10

### Added
- Initial ATHF framework documentation
  - LOCK pattern (Learn, Observe, Check, Keep)
  - 5-level maturity model
  - USING_ATHF.md adoption guide
  - INSTALL.md installation guide
- Example hunt implementations
  - H-0001: macOS Data Collection via AppleScript Detection
  - H-0002: Linux Crontab Persistence Detection
  - H-0003: AWS Lambda Persistence Detection
- Templates
  - HUNT_LOCK.md template
  - Query templates for Splunk, KQL, Elastic
- Documentation
  - README.md with visual enhancements
  - SHOWCASE.md with real results
  - docs/CLI_REFERENCE.md (planned for CLI implementation)
- Knowledge base
  - hunting-knowledge.md expert hunting frameworks
  - AGENTS.md AI assistant instructions
  - environment.md template
- Integration guides
  - MCP_CATALOG.md for tool integrations
  - SIEM integration examples
  - EDR integration examples

### Philosophy
- Framework-first approach: "Structure over software, adapt to your environment"
- Document-first methodology: Works with markdown, git, and AI assistants
- Optional tooling: CLI enhances but doesn't replace core workflow
- Progression-minded: Start simple, scale when complexity demands it

---

## Version History

**Legend:**
- `[Unreleased]` - Changes in development
- `[X.Y.Z]` - Released versions

**Version Format:**
- `X` - Major version (breaking changes)
- `Y` - Minor version (new features, backward compatible)
- `Z` - Patch version (bug fixes, backward compatible)

**Change Categories:**
- `Added` - New features
- `Changed` - Changes to existing functionality
- `Deprecated` - Soon-to-be removed features
- `Removed` - Removed features
- `Fixed` - Bug fixes
- `Security` - Security improvements

---

## Contribution Notes

ATHF is a framework to internalize, not a platform to extend. However, if you've adapted ATHF in interesting ways or have feedback, we'd love to hear about it in [GitHub Discussions](https://github.com/Nebulock-Inc/agentic-threat-hunting-framework/discussions).

For more on the philosophy, see [USING_ATHF.md](../USING_ATHF.md).
