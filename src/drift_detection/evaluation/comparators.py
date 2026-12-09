"""Simple baseline comparators used by fixture evaluation."""

import difflib


def text_diff(before: str, after: str) -> list[str]:
    """Return a unified diff between two serialized configurations."""

    return list(difflib.unified_diff(before.splitlines(), after.splitlines()))


def blind_gitops_changed(before: str, after: str) -> bool:
    """Model blind GitOps as reverting whenever serialized text differs."""

    return bool(text_diff(before, after))
