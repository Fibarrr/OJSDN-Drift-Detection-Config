"""Small command adapters used by bounded lab experiments."""

import re
from typing import Any


def configure(runner: Any, device: str, line: str) -> None:
    """Apply one fixed FRR configuration line and fail on a CLI error."""

    output = runner.run(device, ["vtysh", "-c", "configure terminal", "-c", line, "-c", "end"])
    if re.search(r"%\s*(Unknown|Invalid|Ambiguous|Can't|Command incomplete)", output, re.I):
        raise ValueError(f"FRR rejected configuration: {output}")
