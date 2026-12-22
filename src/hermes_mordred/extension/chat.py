"""Bridge the Mordred extension chat to the real Hermes agent.

Produces a streaming ``chat_handler`` for ``hermes_mordred.extension.api`` that runs
the actual :class:`AIAgent` — the same agent class the messaging platforms use,
so extension chat passes through every Mordred hook (``pre_llm_call``,
``mordred_llm_guard``, network guard, tools). This is what makes the extension
a first-class Hermes client rather than a side channel (SPEC §2.1).

``run_conversation`` is synchronous and streams via a callback from a worker
thread; we marshal those deltas onto the event loop through a queue and re-yield
them from an async generator.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import AsyncIterator, Callable
from typing import Any

from ..recall.turn_context import set_note_after_block
from . import answer_guard

logger = logging.getLogger(__name__)

# Hermes's per-chat key (``gateway_session_key``: memory providers and the context
# engine group a chat's sessions by it). The extension is one chat with many
# sessions, so the key stays the same for all of them; the session id changes.
_GATEWAY_SESSION_KEY = "mordred-extension"

# Streaming-queue bound: real backpressure instead of unbounded memory growth
# when the agent emits deltas faster than the websocket drains them.
_QUEUE_MAXSIZE = 256
# How long the agent's worker thread waits for queue space before dropping a
# delta — a guard against a dead event loop, not a normal-operation path.
_PUT_TIMEOUT = 60.0
# Wall-clock budget for one whole turn (streaming plus consumer drain time,
# not an agent-idle timeout): turns may legitimately run for minutes, but a
# hung turn must not hold the shared lock forever and block every client.
_DEFAULT_TURN_TIMEOUT = 900.0

# The extension chat's toolsets when ``platform_toolsets`` has no ``extension`` entry:
# the user's memory and lookups, nothing that acts on the machine. Every registered
# tool (terminal, files, browser, messaging, ...) used to be offered, which buried a
# small local model's prompt (16k tokens) and the memory Mordred adds to each turn
# (hermes_mordred.recall.turn_context), after which the session is a reader session
# where those tools are refused anyway.
# Skills are not offered either: their three tools were 1.3k of a 3.5k-token prompt
# for a 2B model, which called them for unrelated questions.
DEFAULT_TOOLSETS: tuple[str, ...] = ("mordred_recall", "mordred_telegram", "mordred_activity", "web")

# Appended to Hermes's system prompt for the extension chat. Written for any
# language: the reply follows the user's, and nothing here assumes one.
EXTENSION_RULES = """How to answer in this chat:
- Reply in the language of the user's latest message.
- You can act only through the tools listed. When asked for something none of them does \
(running commands, changing files, sending messages, ...), say plainly that you cannot do it \
here. Never write output, results or confirmations for something no tool did.
- Answer from this conversation, the memory and the tool results you were given. If none of \
them holds the answer, say you could not find it; do not guess names, numbers or dates.
- Keep the answer short."""

# Corrections asked of the model per turn when its answer fails a check
# (hermes_mordred.extension.answer_guard): each one is a short extra model call.
MAX_REPAIRS = 2

# The model is sent the last turns only. A small local model loses the question in a
# long transcript (21-25k tokens per turn on a dev Hermes, most of it history); the
# store keeps every turn, they are just not sent.
HISTORY_TURNS = 6

# Keep strong references to detached-turn drainer tasks and their stores (RUF006):
# a task held only by the event loop can be garbage-collected mid-flight.
_background_tasks: set[asyncio.Future[Any]] = set()


def make_gateway_chat_handler(
    runner: Any, *, turn_timeout: float = _DEFAULT_TURN_TIMEOUT
) -> Callable[[str, dict[str, Any]], AsyncIterator[str]]:
    """Return an async-generator chat handler bound to a live GatewayRunner.

    The turn's conversation is the Hermes session ``context["session_id"]``
    (:mod:`.api` resolves it and sets it; without one, the active session).
    """
    state: dict[str, Any] = {"agent": None, "sig": None, "session_id": None, "turn": 0}
    lock = asyncio.Lock()

    async def handler(content: str, context: dict[str, Any]) -> AsyncIterator[str]:
        from . import sessions

        # Serialize turns so concurrent messages can't interleave in a session.
        async with lock:
            state["turn"] = turn = state["turn"] + 1
            loop = asyncio.get_running_loop()
            sid = await _turn_session(context, loop)
            message = _augment_with_context(content, context)
            state["session_id"] = sid
            agent = _agent_for_turn(runner, state)

            # The session in state.db is the source of truth: it persists across
            # restarts and is shared by every paired surface.
            history = await loop.run_in_executor(None, sessions.load_messages, sid)
            sent = model_history(history)
            plan = answer_guard.plan_turn(content, getattr(agent, "valid_tool_names", None) or (), sent)
            note = answer_guard.note(plan)
            set_note_after_block(sid, note)
            fut, queue, done = _spawn_turn(agent, message + note, sent, loop, persist=message)

            deadline = loop.time() + turn_timeout
            # The answer is checked before it is shown, so it is collected, not streamed.
            parts: list[str] = []
            try:
                while (item := await _next_item(queue, deadline, loop)) is not done:
                    parts.append(item)
            except TimeoutError:
                _abandon_turn(state, queue, done, fut, sid, sent, message)
                logger.warning(
                    "extension chat: turn %d timed out after %.0fs; agent will be rebuilt", turn, turn_timeout
                )
                raise RuntimeError(f"turn_timeout: no completion within {turn_timeout:.0f}s") from None
            except (GeneratorExit, asyncio.CancelledError):
                # The consumer is gone (client disconnected, its task cancelled). The
                # worker thread can't be killed, so the turn finishes detached: its
                # reply stays recoverable via history_get after reconnect (unchecked:
                # a correction needs the model, and nobody is waiting for it).
                _abandon_turn(state, queue, done, fut, sid, sent, message)
                logger.info("extension chat: client disconnected mid-turn %d; turn continues detached", turn)
                raise

            result = await fut  # propagate any exception from the agent run
            if _transient_failure(result):
                result = await _run_again(agent, message + note, message, sent, loop, deadline, result, state, sid)
            answer = (result.get("final_response") if isinstance(result, dict) else "") or "".join(parts)
            try:
                checked = await _checked_answer(
                    agent,
                    plan,
                    content,
                    answer,
                    result,
                    sent,
                    loop,
                    deadline,
                    state,
                    page=bool(context.get("selection")),
                )
            except asyncio.CancelledError:
                # Gone while a correction ran: keep the turn as the model first answered it.
                # The correction may still run in the agent, so the next turn builds another.
                state["agent"] = None
                state["sig"] = None
                _store_in_background(loop, sid, result, sent, message)
                raise
            if isinstance(result, dict) and checked != (result.get("final_response") or ""):
                # A corrected answer, or one only the stream carried.
                result = _with_answer(result, checked)
            # Stored before it is shown: a turn that cannot be stored fails visibly.
            await loop.run_in_executor(None, _store_turn, sid, result, sent, message)
            final = result.get("final_response") if isinstance(result, dict) else ""
            if final:
                yield final

    return handler


async def _turn_session(context: dict[str, Any], loop: asyncio.AbstractEventLoop) -> str:
    """The turn's session: ``context["session_id"]``, else the active one."""
    from . import sessions

    sid = context.get("session_id")
    if isinstance(sid, str) and sid:
        return sid
    resolved: str = await loop.run_in_executor(None, sessions.resolve, None)
    return resolved


def _agent_for_turn(runner: Any, state: dict[str, Any]) -> Any:
    try:
        return _ensure_agent(runner, state)
    except Exception as exc:
        logger.exception("extension chat: agent build failed")
        raise RuntimeError(f"agent_unavailable: {exc}") from exc


def _spawn_turn(
    agent: Any, message: str, history: list[Any], loop: asyncio.AbstractEventLoop, persist: str | None = None
) -> tuple[asyncio.Future[Any], asyncio.Queue[Any], object]:
    """Run one agent turn on a worker thread, streaming deltas into a bounded
    queue. The returned ``done`` sentinel is enqueued when the run finishes."""
    queue: asyncio.Queue[Any] = asyncio.Queue(maxsize=_QUEUE_MAXSIZE)
    done = object()
    gave_up = threading.Event()

    def stream_cb(delta: str) -> None:
        if not delta or gave_up.is_set():
            return
        # Block the agent's worker thread (never the event loop) until the
        # consumer drains — bounded queue = real backpressure.
        f = asyncio.run_coroutine_threadsafe(queue.put(delta), loop)
        try:
            f.result(timeout=_PUT_TIMEOUT)
        except Exception:
            f.cancel()
            # A timed-out put means the loop is wedged, not merely slow —
            # give up on streaming instead of stalling the worker thread
            # _PUT_TIMEOUT per remaining delta.
            gave_up.set()

    def run() -> Any:
        return agent.run_conversation(
            message, conversation_history=history, stream_callback=stream_cb, persist_user_message=persist
        )

    fut = loop.run_in_executor(None, run)
    # put() (vs put_nowait) so a momentarily-full queue can't drop the
    # sentinel; the callback runs on the loop thread.
    fut.add_done_callback(lambda _f: loop.create_task(queue.put(done)))
    return fut, queue, done


async def _next_item(queue: asyncio.Queue[Any], deadline: float, loop: asyncio.AbstractEventLoop) -> Any:
    """Next streamed item, or ``TimeoutError`` once ``deadline`` passes.

    ``asyncio.timeout``, not ``asyncio.wait_for``: on Python 3.11, ``wait_for``
    returns an item that arrives in the same moment the task is cancelled and
    drops the cancellation, so a client that disconnects then would keep the
    turn attached.
    """
    remaining = deadline - loop.time()
    if remaining <= 0:
        raise TimeoutError
    async with asyncio.timeout(remaining):
        return await queue.get()


async def _run_ended(
    queue: asyncio.Queue[Any], done: object, deadline: float, loop: asyncio.AbstractEventLoop, state: dict[str, Any]
) -> None:
    """Wait for a correction to end; one left running (deadline, client gone) is detached."""
    try:
        while await _next_item(queue, deadline, loop) is not done:
            pass
    except (TimeoutError, asyncio.CancelledError):
        _detach(state, queue, done)
        raise


async def _checked_answer(
    agent: Any,
    plan: Any,
    question: str,
    answer: str,
    result: Any,
    sent: list[Any],
    loop: asyncio.AbstractEventLoop,
    deadline: float,
    state: dict[str, Any],
    *,
    page: bool = False,
) -> str:
    """``answer`` after the guard's checks: corrected by the model, else repaired in Python.

    The model sees the question as it did the first time (with the memory block, from
    the turn's ``api_content``) followed by its answer and what to fix, and nothing of
    the earlier conversation. A correction is kept only when it has fewer problems than
    the answer it replaces.
    """
    if isinstance(result, dict) and result.get("failed"):
        return answer  # a failed turn's text is the error, not an answer to check or replace
    turn_msgs = result.get("messages") if isinstance(result, dict) else None
    asked = _turn_user_message(turn_msgs, question)
    api_copy = str(asked.get("api_content") or "")
    tools = _tool_texts(turn_msgs)
    if (
        not plan.action
        and answers_from_sources_only(agent)
        and not answer_guard.has_source(question, plan, memory_entries(api_copy), tools, page, bool(sent))
    ):
        # A small local model with nothing to answer from answers from what it half knows.
        logger.info("extension chat: nothing to answer from; saying so instead of the model's answer")
        return answer_guard.no_source_reply(plan)
    sources = [question, *(_text(m) for m in sent), api_copy, *tools]
    problems = answer_guard.review(answer, plan, sources)
    for attempt in range(MAX_REPAIRS):
        if not problems or loop.time() >= deadline:
            break
        logger.info("extension chat: answer fails %s; asking for a correction", [p.kind for p in problems])
        # Only this exchange: the question as first sent (memory block included) and the
        # answer. A long conversation here made a 2B model translate an older message.
        shown = {k: v for k, v in asked.items() if k in ("role", "content", "api_content")}
        fut, queue, done = _spawn_turn(
            agent,
            answer_guard.repair_request(problems, plan, attempt),
            [shown, {"role": "assistant", "content": answer}],
            loop,
        )
        try:
            await _run_ended(queue, done, deadline, loop, state)
            fixed = await fut
        except TimeoutError:
            break
        text = (fixed.get("final_response") if isinstance(fixed, dict) else "") or ""
        # Drop sentences about the answer ("this is the translation") the request was echoed into.
        text = answer_guard.without_meta(text) or text
        if not text.strip():
            break
        found = answer_guard.review(text, plan, sources)
        if any(p.kind == "number" for p in found):
            # A correction may fix the language and miscopy a number; fix the number here.
            text = answer_guard.fix_numbers(text, found)
            found = answer_guard.review(text, plan, sources)
        if len(found) < len(problems):
            answer, problems = text, found
    return answer_guard.last_resort(answer, problems, plan) if problems else answer


#: Errors a model's server returns now and accepts on the next try.
_TRANSIENT_ERRORS = ("Invalid structured outputs",)


async def _run_again(
    agent: Any,
    message: str,
    persist: str,
    sent: list[Any],
    loop: asyncio.AbstractEventLoop,
    deadline: float,
    failed: Any,
    state: dict[str, Any],
    session_id: str,
) -> Any:
    """The turn run once more after a transient refusal; ``failed`` when there is no time for it.

    Venice sometimes refuses a request it accepts the next time ("Invalid structured
    outputs"), and Hermes does not retry an HTTP 400.
    """
    if loop.time() >= deadline:
        return failed
    logger.info("extension chat: the model's server refused the turn transiently; running it again")
    fut, queue, done = _spawn_turn(agent, message, sent, loop, persist=persist)
    try:
        while await _next_item(queue, deadline, loop) is not done:
            pass
    except TimeoutError:
        _detach(state, queue, done)
        return failed
    except asyncio.CancelledError:
        _abandon_turn(state, queue, done, fut, session_id, sent, persist)
        raise
    return await fut


def _transient_failure(result: Any) -> bool:
    """Whether the run failed with an error worth one more try."""
    if not isinstance(result, dict) or not result.get("failed"):
        return False
    error = str(result.get("error") or "")
    return any(marker in error for marker in _TRANSIENT_ERRORS)


def answers_from_sources_only(agent: Any) -> bool:
    """Whether the chat's model is a local one, which answers only from the user's sources.

    A small model on this machine (a loopback server) knows too little to answer
    general questions; a larger model the user chose ("upgrade the chat AI") does.
    """
    from urllib.parse import urlparse

    host = urlparse(str(getattr(agent, "base_url", "") or "")).hostname or ""
    return host in {"127.0.0.1", "localhost", "::1"} or host.endswith(".localhost")


def memory_entries(api_copy: str) -> str:
    """The memory block's entries in the model's copy of the question (without its header)."""
    from ..recall.turn_context import FOOTER

    start = api_copy.find("[Mordred memory")
    if start < 0:
        return ""
    end = api_copy.find(FOOTER, start)
    block = api_copy[start : end if end >= 0 else len(api_copy)]
    return block.split("\n", 1)[1] if "\n" in block else ""


def _turn_user_message(msgs: Any, question: str) -> dict[str, Any]:
    """This turn's user message in the run's transcript (it carries ``api_content``)."""
    for msg in reversed(msgs if isinstance(msgs, list) else []):
        if isinstance(msg, dict) and msg.get("role") == "user":
            return msg
    return {"role": "user", "content": question}


def _tool_texts(msgs: Any) -> list[str]:
    return [
        _text(m) for m in (msgs if isinstance(msgs, list) else []) if isinstance(m, dict) and m.get("role") == "tool"
    ]


def _with_answer(result: dict[str, Any], answer: str) -> dict[str, Any]:
    """``result`` with its final answer (and the transcript's last reply) replaced by ``answer``."""
    msgs = list(result.get("messages") or [])
    for i in range(len(msgs) - 1, -1, -1):
        if isinstance(msgs[i], dict) and msgs[i].get("role") == "assistant" and not msgs[i].get("tool_calls"):
            msgs[i] = {**msgs[i], "content": answer}
            break
    return {**result, "messages": msgs, "final_response": answer}


def _detach(state: dict[str, Any], queue: asyncio.Queue[Any], done: object) -> None:
    """Leave a run nobody waits for any more to finish on its own.

    Nothing can cancel ``run_conversation`` mid-flight, so instead: force a
    fresh agent for the next turn (the detached thread keeps the old object)
    and keep draining the queue so ``stream_cb`` never wedges the worker
    thread on a full queue.
    """
    state["agent"] = None
    state["sig"] = None

    async def _drain() -> None:
        while await queue.get() is not done:
            pass

    task = asyncio.ensure_future(_drain())
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


def _abandon_turn(
    state: dict[str, Any],
    queue: asyncio.Queue[Any],
    done: object,
    fut: asyncio.Future[Any],
    session_id: str,
    sent: list[Any],
    persist: str,
) -> None:
    """Detach a turn whose consumer is gone (timeout or client disconnect).

    The turn is appended to its session once the run completes. The session is
    append-only, so a newer turn that finished meanwhile keeps its exchange too.
    """
    _detach(state, queue, done)

    def _persist_detached(f: asyncio.Future[Any]) -> None:
        if f.cancelled():
            return
        exc = f.exception()
        if exc is not None:
            logger.warning("extension chat: detached turn failed: %s", exc)
            return
        _store_in_background(asyncio.get_running_loop(), session_id, f.result(), sent, persist)

    fut.add_done_callback(_persist_detached)


def _store_in_background(
    loop: asyncio.AbstractEventLoop, session_id: str, result: Any, sent: list[Any], persist: str
) -> None:
    """:func:`_store_turn_quietly` off the event loop, for a turn nobody waits for."""
    stored = loop.run_in_executor(None, _store_turn_quietly, session_id, result, sent, persist)
    _background_tasks.add(stored)
    stored.add_done_callback(_background_tasks.discard)


def _store_turn(session_id: str, result: Any, sent: list[Any], persist: str) -> None:
    """Append the turn's new messages (the ones beyond what the model was sent) to its session.

    ``persist`` is the question as it is kept (the page context included, the
    answer guard's note left out): see :func:`_with_kept_question`.
    """
    from . import sessions

    msgs = result.get("messages") if isinstance(result, dict) else None
    if isinstance(msgs, list):
        added = _messages_added_this_turn(sent, msgs)
        sessions.append_messages(session_id, _with_kept_question(added, persist))


def _with_kept_question(added: list[Any], persist: str) -> list[Any]:
    """``added`` with this turn's question stored as ``persist`` (new dicts; the run's own are left alone).

    The model was sent the question with the answer guard's note after it.
    Hermes swaps in its ``persist_user_message`` text when it finalizes a turn,
    but not on every exit path, and its own database flush (not used here) is
    where the swap is guaranteed.
    """
    out = list(added)
    for i, msg in enumerate(out):
        content = msg.get("content") if isinstance(msg, dict) else None
        # This turn's question is the one sent as ``persist`` + note; an earlier
        # question re-appended after a diverging prefix is never rewritten.
        if not isinstance(content, str) or msg.get("role") != "user" or not content.startswith(persist):
            continue
        if content != persist:
            out[i] = {**msg, "content": persist}
        break
    return out


def _store_turn_quietly(session_id: str, result: Any, sent: list[Any], persist: str) -> None:
    """:func:`_store_turn` for a turn nobody waits for: a failure is logged, not raised."""
    from . import sessions

    try:
        _store_turn(session_id, result, sent, persist)
    except sessions.SessionNotFound:
        logger.info("extension chat: a detached turn finished after its session was deleted; not stored")
    except Exception as exc:
        logger.warning("extension chat: a detached turn could not be stored (%s)", type(exc).__name__)


def _messages_added_this_turn(history_base: list[Any], msgs: list[Any]) -> list[Any]:
    """The messages ``msgs`` adds beyond its shared prefix with ``history_base``.

    ``history_base`` is what the model was sent (:func:`model_history`); the
    agent returns it followed by the turn's messages. Taking the tail after the
    longest common prefix (rather than ``msgs[len(history_base):]``) degrades
    safely when an agent prepends a system message or compresses history: it
    never DROPS the turn's new messages, at most it re-appends a few
    already-present ones.
    """
    common = 0
    # strict=False: the two are expected to differ in length (base is meant to
    # be a prefix of msgs); we only walk the shared span to find the divergence.
    for base_msg, msg in zip(history_base, msgs, strict=False):
        if base_msg != msg:
            break
        common += 1
    return msgs[common:]


def model_history(history: list[Any]) -> list[Any]:
    """What the model is sent of ``history``: the last :data:`HISTORY_TURNS` exchanges.

    Earlier turns keep their words only: their tool calls and tool results are
    left out, and a search screen's block stays only in the newest message that
    has one (the one a follow-up is about).
    """
    from ..recall.turn_context import strip_search_block

    starts = [i for i, m in enumerate(history) if isinstance(m, dict) and m.get("role") == "user"]
    if not starts:
        return []
    window = history[starts[-HISTORY_TURNS] if len(starts) > HISTORY_TURNS else starts[0] :]
    with_search = [
        i for i, m in enumerate(window) if m.get("role") == "user" and strip_search_block(_text(m)) != _text(m)
    ]
    out: list[Any] = []
    for i, msg in enumerate(window):
        role = msg.get("role")
        if role == "user":
            content = msg.get("content")
            if isinstance(content, str) and with_search and i != with_search[-1]:
                content = strip_search_block(content)
            out.append({"role": "user", "content": content})
        elif role == "assistant" and _text(msg).strip():
            out.append({"role": "assistant", "content": msg.get("content")})
    return out


def _text(msg: dict[str, Any]) -> str:
    content = msg.get("content")
    return content if isinstance(content, str) else ""


def _augment_with_context(content: str, context: dict[str, Any]) -> str:
    parts = []
    url = context.get("url")
    selection = context.get("selection")
    if url:
        parts.append(f"[active browser tab: {url}]")
    if selection:
        parts.append(f"[selected text on page]\n{selection}")
    parts.append(content)
    return "\n\n".join(parts)


def extension_toolsets() -> list[str]:
    """The toolsets offered to the extension chat: ``platform_toolsets.extension``, else :data:`DEFAULT_TOOLSETS`."""
    try:
        from hermes_cli.config import load_config
        from hermes_cli.tools_config import _get_platform_tools

        config = load_config()
        named = config.get("platform_toolsets")
        if isinstance(named, dict) and "extension" in named:
            return sorted(_get_platform_tools(config, "extension"))
    except Exception:
        logger.warning("extension chat: platform_toolsets unreadable; using the default toolsets")
    return list(DEFAULT_TOOLSETS)


def _ensure_agent(runner: Any, state: dict[str, Any]) -> Any:
    """Build (or reuse) the extension's AIAgent via the gateway's own routing.

    One agent is cached, for ``state["session_id"]``: another session builds a new one.
    """
    from gateway.run import _resolve_gateway_model, _resolve_runtime_agent_kwargs
    from run_agent import AIAgent

    model = _resolve_gateway_model(None)
    runtime = _resolve_runtime_agent_kwargs()
    if not model and runtime.get("provider"):
        try:
            from hermes_cli.models import get_default_model_for_provider

            model = get_default_model_for_provider(runtime["provider"])
        except Exception:  # noqa: S110 - optional default-model lookup; absence handled below
            pass

    from . import chat_model

    toolsets = extension_toolsets()
    choice = chat_model.load()
    session_id = state.get("session_id")
    sig = (
        session_id,
        model,
        tuple(sorted((k, str(v)) for k, v in runtime.items() if k != "api_key")),
        tuple(toolsets),
        (choice.backend, choice.model, choice.sealed_key) if choice else None,
    )
    if state["agent"] is not None and state["sig"] == sig:
        return state["agent"]

    if choice is not None:
        # The user upgraded the chat AI: a Venice model Venice labels private (checked when
        # chosen, and again before each turn's memory and each reader tool), with its key
        # from the keyvault. Mordred's reader checks see this model, not config.yaml's.
        endpoint: dict[str, Any] = {
            "provider": "venice",
            "base_url": choice.base_url,
            "api_key": chat_model.api_key(choice),
            "api_mode": "chat_completions",
        }
        if runtime.get("max_tokens"):
            endpoint["max_tokens"] = runtime["max_tokens"]
        model = choice.model
        chat_model.set_active(choice.model, choice.base_url)
    else:
        endpoint = runtime
        chat_model.set_active(None, None)

    agent = AIAgent(
        model=model,
        **endpoint,
        enabled_toolsets=toolsets,
        # It searches every Hermes session, and offering it makes Hermes open its own
        # store for this agent (see session_db below).
        disabled_toolsets=["session_search"],
        max_iterations=int(getattr(runner, "_max_iterations", 0) or 90),
        quiet_mode=True,
        verbose_logging=False,
        # Mordred's hooks (reader mode, the memory block, activity) key on it.
        session_id=session_id,
        platform="extension",
        ephemeral_system_prompt=EXTENSION_RULES,
        gateway_session_key=_GATEWAY_SESSION_KEY,
        # The handler stores the turn itself (:mod:`.sessions`): the answer guard's
        # correction turns and an answer it replaced never reach the session.
        session_db=None,
        fallback_model=getattr(runner, "_fallback_model", None),
    )
    previous = state["agent"]
    state["agent"] = agent
    state["sig"] = sig
    if previous is not None:
        # A detached run's agent is not in ``state`` any more: it may still be running.
        try:
            previous.release_clients()
        except Exception as exc:
            logger.debug("extension chat: the previous agent was not released (%s)", type(exc).__name__)
    logger.info(
        "extension chat: built agent (model=%s, toolsets=%s)", model or "<provider-default>", ",".join(toolsets)
    )
    return agent
