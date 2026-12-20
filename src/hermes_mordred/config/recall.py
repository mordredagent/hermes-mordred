"""Names shared by everything that writes recall's model settings."""

from typing import Any, Final

#: Prefix of the ``.env`` keys that configure recall's models (``recall/headlines.py``, ``recall/recommend.py``).
RECALL_ENV_PREFIX: Final = "MORDRED_RECALL_"
#: The ``setup`` option that saves one recall setting into the encrypted ``.env``.
RECALL_SETTING_OPTION: Final = "--recall-setting"
BAD_RECALL_SETTING: Final = "expected MORDRED_RECALL_NAME=VALUE"
#: Local model choices in the extension (translation, chat): the small loopback model (Bonsai), or the
#: headline model (Gemma).
LOCAL_MODEL_SMALL: Final = "small"
LOCAL_MODEL_LARGE: Final = "large"


def thinking_off_fields() -> dict[str, Any]:
    """Returns new request body fields that turn a local model's thinking off (the server's and its template's)."""
    return {"enable_thinking": False, "chat_template_kwargs": {"enable_thinking": False}}
