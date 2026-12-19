"""Launch contracts for Hermes installations with replaceable environments."""

import os
from pathlib import Path
from typing import Final

HERMES_LAUNCHER: Final = Path("hermes-agent/.hermes/bin/hermes")
#: Written by the standalone installer: one line, the hermes-agent commit it pinned.
PINNED_HERMES_MARKER: Final = Path("mordred/pinned-hermes")
MANAGED_INTERPRETER: Final = "installs/*/environments/*/venv/bin/*"
EXTENSION_MODULE_ARGS: Final = ("--run-module", "mordred_hermes.extension")
MISSING_LAUNCHER: Final = "Cannot start the extension without the managed Hermes launcher at {launcher}."

PYTHON_PATH: Final = "PYTHONPATH"
_AGENT_PATH: Final = "_MORDRED_AGENT_PYTHONPATH"
SAVE_AGENT_PATH: Final = f'export {_AGENT_PATH}="${{{PYTHON_PATH}-}}" && '
SOURCE_SETTINGS: Final = 'set -a && . "$1" && set +a && shift && '
EXEC_SERVER: Final = 'exec "$@"'
SHELL_COMMAND: Final = ("/bin/sh", "-c")
SERVER_COMMAND_NAME: Final = "mordred-extension-serve"


def restore_agent_pythonpath() -> list[str]:
    """Keep Hermes dependencies first for child tools and return the extra paths for the running gateway."""
    extra = os.environ.pop(_AGENT_PATH, "")
    if not extra:
        return []
    runtime = os.environ.get(PYTHON_PATH)
    os.environ[PYTHON_PATH] = os.pathsep.join((runtime, extra)) if runtime else extra
    return extra.split(os.pathsep)
