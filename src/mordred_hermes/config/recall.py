"""Limits of the recall memory block that Hermes adds to each chat turn."""

from typing import Final

#: Events in the block for a remote chat model, which searches by itself when it needs more.
MAX_EVENTS: Final = 3
#: A model on this Mac rarely calls the search tool itself, so its block carries more events.
LOCAL_MAX_EVENTS: Final = 5
