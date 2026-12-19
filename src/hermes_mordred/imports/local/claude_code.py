"""Claude Code sessions: ``~/.claude/projects/<encoded path>/*.jsonl``.

One row per event; ``user`` and ``assistant`` rows carry ``message.content`` as
a string or a list of blocks. Only ``text`` blocks are kept (tool use, tool
results and thinking are skipped), and so are meta rows (``isMeta``),
sub-agent rows (``isSidechain``) and compaction summaries (``isCompactSummary``),
which Claude Code writes as a user row. An entry's key is the row's ``uuid``. The
first row's ``cwd`` is the folder the session worked in. A slash-command row
becomes the command as the owner typed it: ``/name arguments``, or ``/name``
without arguments (``/clear``, ``/exit``). The title is the custom title, else
the first line of the first owner entry that does not start with ``/``, else the
first line of the first owner entry.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

from ._jsonl import is_wrapped_in_tag, rows
from ._model import Entry, Transcript, clean_text, iso_seconds, safe_key, title_of

GLOB = "*.jsonl"

# Claude Code records a slash command as a run of these tags, in either order:
# ``<command-message>clear</command-message>\n<command-name>/clear</command-name>\n<command-args></command-args>``.
_COMMAND_TAG: Final = re.compile(r"\s*<(command-(?:name|message|args))>(.*?)</\1>", re.DOTALL)
_COMMAND_RECORD: Final = re.compile(rf"\A(?:{_COMMAND_TAG.pattern})+", re.DOTALL)


def _text(message: Any) -> str:
    content = message.get("content") if isinstance(message, dict) else message
    if isinstance(content, str):
        chunks = [content]
    elif isinstance(content, list):
        chunks = [
            block["text"]
            for block in content
            if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str)
        ]
    else:
        return ""
    return clean_text("\n".join(chunk for chunk in chunks if not is_wrapped_in_tag(chunk)))


def format_owner_text(text: str) -> str:
    """Returns an owner row's text; a slash-command row becomes ``/name arguments`` or ``/name`` ("" if nameless)."""
    record = _COMMAND_RECORD.match(text)
    if record is None:
        return text
    fields = {tag: value.strip() for tag, value in _COMMAND_TAG.findall(record.group(0))}
    name = fields.get("command-name", "")
    arguments = fields.get("command-args", "")
    if not name:
        return ""
    return f"{name} {arguments}" if arguments else name


def find_title_past_commands(entries: tuple[Entry, ...]) -> str:
    """Returns the title from the first owner entry not starting with ``/``, else from the first owner entry."""
    typed = tuple(entry for entry in entries if entry.role == "owner" and not entry.text.startswith("/"))
    return title_of(typed) or title_of(entries)


def files(root: Path) -> Iterator[Path]:
    yield from sorted(root.rglob(GLOB))


def read(path: Path) -> list[Transcript]:
    session: str | None = None
    title = ""
    place = ""
    entries: list[Entry] = []
    seen: set[str] = set()
    for row in rows(path):
        if session is None and isinstance(row.get("sessionId"), str):
            session = row["sessionId"]
        if not place and isinstance(row.get("cwd"), str):
            place = row["cwd"]
        if row.get("type") == "custom-title" and isinstance(row.get("customTitle"), str):
            title = row["customTitle"].strip()[:80]
        role = row.get("type")
        if (
            role not in ("user", "assistant")
            or row.get("isMeta")
            or row.get("isSidechain")
            or row.get("isCompactSummary")
        ):
            continue
        text = _text(row.get("message"))
        if role == "user":
            text = format_owner_text(text)
        if not text:
            continue
        key = safe_key(row.get("uuid"), f"n{len(entries) + 1:06d}")
        if key in seen:
            continue
        seen.add(key)
        entries.append(
            Entry(
                key=key,
                role="owner" if role == "user" else "agent",
                sent_at=iso_seconds(row.get("timestamp")),
                text=text,
            )
        )
    if not entries:
        return []
    kept = tuple(entries)
    return [
        Transcript(
            key=safe_key(session or path.stem, path.stem),
            title=title or find_title_past_commands(kept),
            entries=kept,
            place=place,
        )
    ]
