"""The selection translator: the prompt it sends, the streamed answer it keeps, and its refusals."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from hermes_mordred.recall import translate as tr
from hermes_mordred.recall.headlines import HeadlineTarget

_TARGET = HeadlineTarget("http://127.0.0.1:8082/v1", "small")


def _fake_stream(pieces: list[str], calls: list[tuple[str, dict[str, Any]]]) -> Any:
    def stream(url: str, body: dict[str, Any], _timeout: float) -> Iterator[str]:
        calls.append((url, body))
        yield from pieces

    return stream


def test_pieces_stream_through_and_the_whole_translation_returns() -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    got: list[str] = []
    whole = tr.translate(
        "The meeting is on Thursday.",
        "ja",
        target=_TARGET,
        on_piece=got.append,
        stream=_fake_stream(["  会議は", "木曜日", "です。"], calls),
    )
    assert whole == "会議は木曜日です。"
    assert got == ["会議は", "木曜日", "です。"]
    [(url, body)] = calls
    assert url == "http://127.0.0.1:8082/v1/chat/completions"
    assert body["model"] == "small" and body["chat_template_kwargs"] == {"enable_thinking": False}
    user = body["messages"][-1]["content"]
    assert "日本語" in user and "<text>\nThe meeting is on Thursday.\n</text>" in user


def test_other_languages_get_the_english_prompt_with_the_language_named() -> None:
    [system, user] = tr.messages("会議は木曜日です。", "de-AT")
    assert system["content"] == "You are a translator."
    assert "into natural German" in user["content"] and "会議は木曜日です。" in user["content"]
    assert "Traditional Chinese" in tr.messages("x", "zh-TW")[1]["content"]
    assert "Simplified Chinese" in tr.messages("x", "zh-CN")[1]["content"]


def test_thinking_is_left_out_of_the_translation() -> None:
    got: list[str] = []
    whole = tr.translate(
        "x",
        "ja",
        target=_TARGET,
        on_piece=got.append,
        stream=_fake_stream(["<thi", "nk>plan the answer", "</think>\n", "訳文"], []),
    )
    assert whole == "訳文" and "".join(got) == "訳文"


def test_the_selection_is_cut_to_the_extension_limit() -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    tr.translate("a" * 5000, "ja", target=_TARGET, on_piece=lambda _p: None, stream=_fake_stream(["訳"], calls))
    assert "a" * tr.MAX_CHARS + "\n</text>" in calls[0][1]["messages"][-1]["content"]
    assert "a" * (tr.MAX_CHARS + 1) not in calls[0][1]["messages"][-1]["content"]


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"target": None}, "recall_agent_unavailable"),
        ({"text": "   "}, "invalid_request"),
        ({"language": "Japanese!"}, "invalid_request"),
        ({"pieces": []}, "recall_translate_empty"),
    ],
)
def test_refusals_are_content_free_codes(kwargs: dict[str, Any], code: str) -> None:
    pieces = kwargs.pop("pieces", ["訳"])
    args: dict[str, Any] = {"text": "secret page text", "language": "ja", "target": _TARGET, **kwargs}
    with pytest.raises(tr.TranslateError) as caught:
        tr.translate(
            args["text"],
            args["language"],
            target=args["target"],
            on_piece=lambda _p: None,
            stream=_fake_stream(pieces, []),
        )
    assert caught.value.code == code
    assert "secret" not in str(caught.value)


def test_a_failing_model_is_reported_and_its_response_closed() -> None:
    closed: list[bool] = []

    class _Broken:
        def __iter__(self) -> _Broken:
            return self

        def __next__(self) -> str:
            raise OSError("connection reset")

        def close(self) -> None:
            closed.append(True)

    with pytest.raises(tr.TranslateError) as caught:
        tr.translate("x", "ja", target=_TARGET, on_piece=lambda _p: None, stream=lambda *_a: _Broken())
    assert caught.value.code == "recall_agent_failed"
    assert closed == [True]


def test_cancelling_stops_reading() -> None:
    got: list[str] = []
    tr.translate(
        "x",
        "ja",
        target=_TARGET,
        on_piece=got.append,
        cancelled=lambda: len(got) >= 1,
        stream=_fake_stream(["一", "二", "三"], []),
    )
    assert got == ["一"]


def test_translate_selection_uses_the_agent_model_and_refuses_a_remote_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MORDRED_RECALL_LLM_ENDPOINT", raising=False)
    monkeypatch.delenv("MORDRED_RECALL_LLM_MODEL", raising=False)
    monkeypatch.setenv("MORDRED_RECALL_AGENT_ENDPOINT", "https://example.com/v1")
    monkeypatch.setenv("MORDRED_RECALL_AGENT_MODEL", "small")
    assert tr.translate_selection("x", "ja", on_piece=lambda _p: None).error == "recall_agent_unavailable"
    monkeypatch.delenv("MORDRED_RECALL_AGENT_ENDPOINT")
    assert tr.translate_selection("x", "ja", on_piece=lambda _p: None).error == "recall_agent_unavailable"


_LARGE = HeadlineTarget("http://127.0.0.1:8081/v1", "large")


class _Server:
    """Stands in for the headline model's on-demand server."""

    def __init__(self, *, up: bool, loads: bool = True) -> None:
        self.up = up
        self.loads = loads
        self.busy = 0
        self.uses = 0
        self.checks_scheduled = 0

    def using(self, on_loading: Any, cancelled: Any = lambda: False) -> Any:
        server = self
        server.uses += 1

        class _Use:
            def __enter__(self) -> bool:
                if server.loads:
                    on_loading()
                server.busy += 1
                return server.up

            def __exit__(self, *_exc: object) -> None:
                server.busy -= 1

        return _Use()

    def schedule_idle_release(self) -> None:
        self.checks_scheduled += 1


@pytest.fixture
def small_model(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, Any]]]:
    """The small model configured as the agent model; every request it or the large model gets is recorded."""
    monkeypatch.setenv("MORDRED_RECALL_AGENT_ENDPOINT", _TARGET.base_url)
    monkeypatch.setenv("MORDRED_RECALL_AGENT_MODEL", _TARGET.model)
    calls: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(tr, "_stream", _fake_stream(["訳"], calls))
    return calls


def test_the_large_model_translates_once_its_server_is_up(small_model: list[tuple[str, dict[str, Any]]]) -> None:
    server = _Server(up=True)
    loading: list[bool] = []
    outcome = tr.translate_selection(
        "x",
        "ja",
        on_piece=lambda _p: None,
        model="large",
        large=(_LARGE, server),
        on_loading=lambda: loading.append(True),
    )
    assert outcome == tr.TranslationOutcome(None, "large")
    assert [(url, body["model"]) for url, body in small_model] == [(f"{_LARGE.base_url}/chat/completions", "large")]
    assert loading == [True]
    assert server.busy == 0 and server.checks_scheduled == 1


def test_the_small_model_translates_when_the_large_one_does_not_start(
    small_model: list[tuple[str, dict[str, Any]]],
) -> None:
    server = _Server(up=False)
    outcome = tr.translate_selection("x", "ja", on_piece=lambda _p: None, model="large", large=(_LARGE, server))
    assert outcome == tr.TranslationOutcome(None, "small")
    assert [body["model"] for _url, body in small_model] == ["small"]
    assert server.busy == 0 and server.checks_scheduled == 1


def test_the_headline_model_is_named_when_it_translates_for_lack_of_a_small_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MORDRED_RECALL_AGENT_ENDPOINT", raising=False)
    monkeypatch.delenv("MORDRED_RECALL_AGENT_MODEL", raising=False)
    monkeypatch.setenv("MORDRED_RECALL_LLM_ENDPOINT", _LARGE.base_url)
    monkeypatch.setenv("MORDRED_RECALL_LLM_MODEL", _LARGE.model)
    calls: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(tr, "_stream", _fake_stream(["訳"], calls))
    outcome = tr.translate_selection("x", "ja", on_piece=lambda _p: None)
    assert [body["model"] for _url, body in calls] == ["large"]
    assert outcome == tr.TranslationOutcome(None, "large")


def test_a_translation_cancelled_before_it_starts_leaves_the_server_untouched(
    small_model: list[tuple[str, dict[str, Any]]],
) -> None:
    server = _Server(up=True)
    outcome = tr.translate_selection(
        "x", "ja", on_piece=lambda _p: None, cancelled=lambda: True, model="large", large=(_LARGE, server)
    )
    assert outcome.error is None
    assert server.uses == 0 and server.checks_scheduled == 0 and small_model == []


def test_a_translation_cancelled_while_the_large_model_loads_does_not_fall_back_to_the_small_one(
    small_model: list[tuple[str, dict[str, Any]]],
) -> None:
    server = _Server(up=False)
    gone: list[bool] = []
    outcome = tr.translate_selection(
        "x",
        "ja",
        on_piece=lambda _p: None,
        cancelled=lambda: bool(gone),
        model="large",
        large=(_LARGE, server),
        on_loading=lambda: gone.append(True),  # the panel closes while the model loads
    )
    assert outcome.error is None
    assert small_model == []
    assert server.busy == 0 and server.checks_scheduled == 1


def test_the_large_model_translates_without_a_server_hermes_runs(
    small_model: list[tuple[str, dict[str, Any]]],
) -> None:
    outcome = tr.translate_selection("x", "ja", on_piece=lambda _p: None, model="large", large=(_LARGE, None))
    assert outcome == tr.TranslationOutcome(None, "large")
    assert [body["model"] for _url, body in small_model] == ["large"]


def _headline_down(monkeypatch: pytest.MonkeyPatch, *, before_failing: list[str]) -> list[tuple[str, dict[str, Any]]]:
    """The headline endpoint yields ``before_failing`` and then drops the connection; the small one answers."""
    calls: list[tuple[str, dict[str, Any]]] = []

    def stream(url: str, body: dict[str, Any], _timeout: float) -> Iterator[str]:
        calls.append((url, body))
        if url.startswith(_LARGE.base_url):
            yield from before_failing
            raise OSError("connection refused")
        yield "訳"

    monkeypatch.setattr(tr, "_stream", stream)
    return calls


def test_the_small_model_translates_when_the_headline_endpoint_hermes_does_not_run_is_down(
    small_model: list[tuple[str, dict[str, Any]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _headline_down(monkeypatch, before_failing=[])
    got: list[str] = []
    outcome = tr.translate_selection("x", "ja", on_piece=got.append, model="large", large=(_LARGE, None))
    assert outcome == tr.TranslationOutcome(None, "small")
    assert [body["model"] for _url, body in calls] == ["large", "small"]
    assert got == ["訳"]


def test_a_headline_endpoint_failing_mid_translation_is_reported_not_finished_by_the_small_model(
    small_model: list[tuple[str, dict[str, Any]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _headline_down(monkeypatch, before_failing=["会議"])
    got: list[str] = []
    outcome = tr.translate_selection("x", "ja", on_piece=got.append, model="large", large=(_LARGE, None))
    assert outcome == tr.TranslationOutcome("recall_agent_failed", "large")
    assert [body["model"] for _url, body in calls] == ["large"]
    assert got == ["会議"]


def test_a_cancelled_translation_does_not_fall_back_when_the_headline_endpoint_is_down(
    small_model: list[tuple[str, dict[str, Any]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _headline_down(monkeypatch, before_failing=[])
    outcome = tr.translate_selection(
        "x", "ja", on_piece=lambda _p: None, cancelled=lambda: bool(calls), model="large", large=(_LARGE, None)
    )
    assert outcome.model == "large"
    assert [body["model"] for _url, body in calls] == ["large"]


def test_without_a_small_model_a_headline_endpoint_that_is_down_is_a_failure(
    no_small_model: list[tuple[str, dict[str, Any]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _headline_down(monkeypatch, before_failing=[])
    outcome = tr.translate_selection("x", "ja", on_piece=lambda _p: None, model="large", large=(_LARGE, None))
    assert outcome == tr.TranslationOutcome("recall_agent_failed", "large")
    assert [body["model"] for _url, body in calls] == ["large"]


@pytest.fixture
def no_small_model(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, Any]]]:
    """Only the headline model configured; every request a model gets is recorded."""
    monkeypatch.delenv("MORDRED_RECALL_AGENT_ENDPOINT", raising=False)
    monkeypatch.delenv("MORDRED_RECALL_AGENT_MODEL", raising=False)
    monkeypatch.setenv("MORDRED_RECALL_LLM_ENDPOINT", _LARGE.base_url)
    monkeypatch.setenv("MORDRED_RECALL_LLM_MODEL", _LARGE.model)
    calls: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(tr, "_stream", _fake_stream(["訳"], calls))
    return calls


def test_without_a_small_model_the_small_choice_starts_the_headline_server(
    no_small_model: list[tuple[str, dict[str, Any]]],
) -> None:
    server = _Server(up=True)
    outcome = tr.translate_selection("x", "ja", on_piece=lambda _p: None, model="small", large=(_LARGE, server))
    assert outcome == tr.TranslationOutcome(None, "large")
    assert server.uses == 1 and server.checks_scheduled == 1
    assert [body["model"] for _url, body in no_small_model] == ["large"]


def test_without_a_small_model_a_headline_server_that_does_not_start_is_a_failure(
    no_small_model: list[tuple[str, dict[str, Any]]],
) -> None:
    server = _Server(up=False)
    outcome = tr.translate_selection("x", "ja", on_piece=lambda _p: None, model="small", large=(_LARGE, server))
    assert outcome == tr.TranslationOutcome("recall_agent_failed", "large")  # a model is set: not "unavailable"
    assert no_small_model == []


def test_the_small_choice_leaves_the_headline_server_alone_when_a_small_model_is_set(
    small_model: list[tuple[str, dict[str, Any]]],
) -> None:
    server = _Server(up=True)
    outcome = tr.translate_selection("x", "ja", on_piece=lambda _p: None, model="small", large=(_LARGE, server))
    assert outcome == tr.TranslationOutcome(None, "small")
    assert server.uses == 0 and server.checks_scheduled == 0
    assert [body["model"] for _url, body in small_model] == ["small"]


@pytest.mark.parametrize(
    ("tag", "ok"), [("ja", True), ("en-US", True), ("zh-Hant", True), ("日本語", False), ("", False), (3, False)]
)
def test_language_tags(tag: object, ok: bool) -> None:
    assert tr.valid_language(tag) is ok


def test_the_service_gives_translation_the_headline_writers_server(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    from hermes_mordred.recall.service import RecallService

    monkeypatch.setenv("MORDRED_RECALL_LLM_ENDPOINT", _LARGE.base_url)
    monkeypatch.setenv("MORDRED_RECALL_LLM_MODEL", _LARGE.model)
    monkeypatch.delenv("MORDRED_RECALL_LLM_COMMAND", raising=False)
    asked: list[Any] = []
    monkeypatch.setattr(tr, "translate_selection", lambda *_a, model, large, **_k: asked.append((model, large)))
    service = RecallService(home=tmp_path)

    def translate(model: str) -> None:
        service.translate("x", "ja", model=model, on_piece=print, on_loading=print, cancelled=lambda: False)

    translate("large")  # no command: Hermes runs no server, so the headline model is asked as it is
    monkeypatch.setenv("MORDRED_RECALL_LLM_COMMAND", "/bin/sh -c serve")
    service = RecallService(home=tmp_path)
    translate("small")
    translate("large")
    writer = service._headline_writer()
    assert asked[0] == ("large", (_LARGE, None))
    assert asked[1:] == [("small", (writer.target, writer._server)), ("large", (writer.target, writer._server))]
    assert writer._server is not None
