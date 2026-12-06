"""ATHF CLI commands (base commands only)."""

from athf.commands.attack import attack
from athf.commands.context import context
from athf.commands.env import env
from athf.commands.hunt import hunt
from athf.commands.init import init
from athf.commands.investigate import investigate
from athf.commands.research import research
from athf.commands.similar import similar

# Elastic Stack & Elastic Security (SIEM) primary query store integration
try:
    from athf.commands.elastic import elastic
except ImportError:
    elastic = None  # type: ignore[assignment]

__all__ = [
    "attack",
    "init",
    "hunt",
    "investigate",
    "research",
    "context",
    "similar",
    "env",
    "elastic",
]
