"""Launch contracts for Hermes installations with replaceable environments."""

from pathlib import Path
from typing import Final

HERMES_LAUNCHER: Final = Path("hermes-agent/.hermes/bin/hermes")
MANAGED_INTERPRETER: Final = "installs/*/environments/*/venv/bin/*"
EXTENSION_MODULE_ARGS: Final = ("--run-module", "mordred_hermes.extension")
MISSING_LAUNCHER: Final = "Cannot start the extension without the managed Hermes launcher at {launcher}."
