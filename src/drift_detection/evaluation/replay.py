"""Pure helpers used by fixture replay."""

from copy import deepcopy
from typing import Any


def apply_mutations(state: dict[str, Any], mutations: list[dict[str, Any]]) -> dict[str, Any]:
    """Return a mutated copy of state without changing the input object."""

    state = deepcopy(state)
    for mutation in mutations:
        parent = state
        for key in mutation["path"][:-1]:
            parent = parent[key]
        parent[mutation["path"][-1]] = deepcopy(mutation["value"])
    return state
