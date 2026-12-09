"""Research evaluation helpers kept separate from the core detector."""

from .metrics import summarize
from .replay import apply_mutations
from .fixture_replay import replay_decisions, replay_fixtures
from .comparators import blind_gitops_changed, text_diff

__all__ = ["apply_mutations", "blind_gitops_changed", "replay_decisions",
           "replay_fixtures", "summarize", "text_diff"]
