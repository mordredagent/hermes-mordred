"""Names shared by everything that writes recall's model settings."""

from typing import Final

#: Prefix of the ``.env`` keys that configure recall's models (``recall/headlines.py``, ``recall/recommend.py``).
RECALL_ENV_PREFIX: Final = "MORDRED_RECALL_"
#: The ``setup`` option that saves one recall setting into the encrypted ``.env``.
RECALL_SETTING_OPTION: Final = "--recall-setting"
BAD_RECALL_SETTING: Final = "expected MORDRED_RECALL_NAME=VALUE"
#: Translation model choices in the extension: the small loopback model (Bonsai), or the headline model (Gemma).
TRANSLATION_MODEL_SMALL: Final = "small"
TRANSLATION_MODEL_LARGE: Final = "large"
