"""Fresh checked Windows policy decisions, exercised above the real coordinator.

``native`` cases change real ACLs and identities and run only on Windows.
"""

from __future__ import annotations

import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from mordred_hermes import llm_guard
from mordred_hermes._core._config_io import CanonicalPaths, canonical_session
from mordred_hermes.llm_guard import _windows_policy, auxiliary_guard, enforce, harness_detect, local_adapter
from mordred_hermes.llm_guard._exceptions import MordredSessionRefused
from tests._helpers import PlatformSys
from tests.test_private_fs_confidential_windows import descriptor
from tests.test_private_fs_confidential_windows import shared_home as shared_home

native = pytest.mark.skipif(os.name != "nt", reason="actual Windows policy ACL and identity admission")

PROMPT_ONCE = b'{"policy":"strict","cloud_attempt_action":"prompt-once"}'
CLOUD = SimpleNamespace(base_url="https://api.openai.com/v1")


class Audit:
    def __init__(self):
        self.entries = []

    def append(self, entry):
        self.entries.append(entry)


def _set_platform(monkeypatch, platform):
    monkeypatch.setattr(llm_guard._registration, "sys", PlatformSys(platform))
    monkeypatch.setattr(_windows_policy, "sys", PlatformSys(platform))


def policy_of(paths):
    return paths.home / "mordred" / "policy.json"


def mark_pending(policy):
    policy.with_name(".policy-write.pending").write_bytes(b"pending")


def publish(paths, policy, config=None, *, create=False):
    with canonical_session(paths, scope="policy", create=create) as session, session.policy_update() as update:
        if config is not None:
            update.put_config(config)
        update.put_policy(policy)
        update.commit()


def wrap(monkeypatch, module, policy, *names):
    """Wrap ``names`` as pair resolvers with an in-memory audit writer."""
    monkeypatch.setattr(auxiliary_guard, "build_audit_writer", lambda path: Audit())
    for name in names:
        auxiliary_guard._wrap_pair_resolver(
            module, name, policy_json_path=policy, audit_path=policy.with_name("audit.log")
        )


def point_registration(monkeypatch, profile, writer):
    monkeypatch.setattr(llm_guard._registration, "DEFAULT_POLICY_JSON_PATH", policy_of(profile))
    monkeypatch.setattr(llm_guard._registration, "DEFAULT_CONFIG_PATH", profile.home / "config.yaml")
    monkeypatch.setattr(llm_guard._registration, "_build_audit_writer", writer)


@pytest.fixture
def profile(tmp_path, monkeypatch):
    if os.name != "nt":
        from mordred_hermes._core import _config_io as cio
        from mordred_hermes._private_fs import open_private_directory

        monkeypatch.setattr(cio, "open_confidential_directory", open_private_directory)
        monkeypatch.setattr(cio, "open_optional_confidential_directory", open_private_directory)
        monkeypatch.setattr(cio, "open_optional_private_directory", open_private_directory)
    paths = CanonicalPaths(tmp_path / "home")
    allow = {"policy": "strict", "allow_cloud_llm": True, "cloud_provider_allowlist": ["openai"]}
    publish(paths, json.dumps(allow).encode(), b"{}", create=True)
    _set_platform(monkeypatch, "win32")
    enforce._reset_state()
    auxiliary_guard.reset_caches()
    return paths


def run_provider(paths, **kwargs):
    enforce.check_runtime_provider(
        policy_mode="off",
        policy_json_path=paths.home / "mordred" / paths.policy_name,
        active_provider="openai",
        audit=Audit(),
        **kwargs,
    )


def test_runtime_reads_actual_mode_before_early_allow(profile):
    publish(profile, b'{"policy":"strict"}')
    with pytest.raises(MordredSessionRefused):
        run_provider(profile)


@pytest.mark.parametrize("damage", ["pending", "bad-policy", "bad-config", "policy-shape", "config-shape"])
def test_previously_allowed_request_refuses_damaged_pair(profile, damage):
    run_provider(profile)
    policy, config = policy_of(profile), profile.home / "config.yaml"
    target, data = {
        "pending": (policy.with_name(".policy-write.pending"), b"pending"),
        "bad-policy": (policy, b"not json"),
        "bad-config": (config, b"["),
        "policy-shape": (policy, b"[]"),
        "config-shape": (config, b"[]"),
    }[damage]
    target.write_bytes(data)
    with pytest.raises(MordredSessionRefused):
        run_provider(profile)


@pytest.mark.parametrize("entrypoint", ["harness", "adapter", "session", "aux-cache"])
def test_all_entrypoints_refuse_pending(profile, entrypoint):
    policy = policy_of(profile)
    if entrypoint == "aux-cache":
        auxiliary_guard._guard_inputs(policy)
    mark_pending(policy)
    with pytest.raises(MordredSessionRefused):
        if entrypoint == "harness":
            harness_detect.check_harness_primary(
                policy_mode="off", config_path=profile.home / "config.yaml", audit=Audit()
            )
        elif entrypoint == "adapter":
            local_adapter.build_mordred_local_profile(policy_json_path=policy)
        elif entrypoint == "session":
            enforce.check_session_provider(
                policy_mode="off", policy_json_path=policy, active_provider="openai", audit=Audit()
            )
        else:
            auxiliary_guard._guard_inputs(policy)


def test_auxiliary_refuses_before_resolver_operation(profile):
    calls = []
    module = SimpleNamespace(resolve=lambda provider: calls.append(provider))
    policy = policy_of(profile)
    auxiliary_guard._wrap_pair_resolver(
        module, "resolve", policy_json_path=policy, audit_path=policy.with_name("audit.log")
    )
    mark_pending(policy)
    with pytest.raises(MordredSessionRefused):
        module.resolve("openai")
    assert not calls


def test_session_wrapper_does_not_swallow_unsafe_configuration(profile, monkeypatch):
    point_registration(monkeypatch, profile, lambda path: Audit())
    (profile.home / "config.yaml").write_bytes(b"[]")
    with pytest.raises(MordredSessionRefused):
        llm_guard._registration._on_session_start_enforce()


def test_hook_cannot_fail_open_when_audit_construction_fails(profile, monkeypatch):
    def broken(path):
        raise OSError("audit unavailable")

    point_registration(monkeypatch, profile, broken)
    with pytest.raises(MordredSessionRefused):
        try:  # noqa: SIM105 -- reproduce Hermes hook swallowing boundary.
            llm_guard._registration._on_pre_api_request_enforce(provider="openai")
        except Exception:
            pass  # Hermes' hook dispatcher swallows ordinary errors.


def test_prompt_grant_expires_on_checked_generation_change(profile):
    publish(profile, PROMPT_ONCE, b"{}")
    prompts = []
    run_provider(profile, prompt_fn=lambda provider: prompts.append(provider) or True)
    run_provider(profile, prompt_fn=lambda provider: pytest.fail("same generation prompted twice"))
    publish(profile, PROMPT_ONCE, b"model: {provider: openai}")
    with pytest.raises(MordredSessionRefused):
        run_provider(profile, prompt_fn=lambda provider: False)
    assert prompts == ["openai"]


def test_checked_snapshot_is_single_and_released_before_prompt(profile, monkeypatch):
    calls = []
    original = _windows_policy.read_canonical_snapshot

    def reader(paths):
        calls.append(paths)
        result = original(paths)
        # A concurrent writer changes the pair after this generation was read.
        publish(paths, b'{"policy":"strict"}')
        return result

    publish(profile, PROMPT_ONCE)
    monkeypatch.setattr(_windows_policy, "read_canonical_snapshot", reader)

    def prompt(provider):
        # Nonblocking admission proves no canonical lock survives the snapshot.
        with canonical_session(profile, scope="policy", blocking=False):
            pass
        return True

    run_provider(profile, prompt_fn=prompt)
    assert len(calls) == 1
    with pytest.raises(MordredSessionRefused):
        run_provider(profile, prompt_fn=prompt)


@pytest.mark.parametrize("fault", ["home:open", "policy:open", "home:close", "policy:close"])
def test_admission_and_cleanup_errors_never_authorize(monkeypatch, tmp_path, fault):
    from mordred_hermes._core import _config_io as cio
    from tests.test_config_io import Backend

    backend = Backend()
    monkeypatch.setattr(cio, "open_optional_confidential_directory", backend.open_home)
    monkeypatch.setattr(cio, "open_optional_private_directory", backend.open_policy)
    _set_platform(monkeypatch, "win32")
    backend.fault = fault
    with pytest.raises(MordredSessionRefused):
        run_provider(CanonicalPaths(tmp_path / "home"))
    assert not backend.home.locked and not backend.policy.locked


def test_only_checked_absence_keeps_fresh_install_default(monkeypatch, tmp_path):
    from mordred_hermes._core import _config_io as cio
    from tests.test_config_io import Backend

    backend = Backend()
    backend.home_present = False
    monkeypatch.setattr(cio, "open_optional_confidential_directory", backend.open_home)
    _set_platform(monkeypatch, "win32")
    run_provider(CanonicalPaths(tmp_path / "home"))


@pytest.mark.parametrize(
    "malformed",
    [
        b'{"policy":[]}',
        b'{"policy":"off","allow_cloud_llm":"false"}',
        b'{"policy":"off","cloud_provider_allowlist":[true]}',
        b'{"policy":"off","cloud_attempt_action":[]}',
        b'{"policy":"off","local_llm_endpoint":12}',
    ],
    ids=["mode", "bool", "allowlist", "action", "endpoint"],
)
def test_malformed_fields_never_authorize_off_mode(profile, malformed):
    policy_of(profile).write_bytes(malformed)
    with pytest.raises(MordredSessionRefused):
        run_provider(profile)


def test_oversize_policy_refuses_without_touching_bytes(profile):
    target = policy_of(profile)
    content = b" " * (8 * 1024 * 1024 + 1)
    target.write_bytes(content)
    with pytest.raises(MordredSessionRefused):
        run_provider(profile)
    assert target.read_bytes() == content


@pytest.mark.parametrize(
    "bad_config",
    [
        b"plugins: []",
        b"auxiliary: {vision: []}",
        b"fallback_providers: nope",
        b"model: {provider: false}",
        # Malformed route fields cannot bypass admission in off mode either.
        b"auxiliary: {vision: {provider: true}}",
        b'auxiliary: {vision: {enabled: "false"}}',
        b"auxiliary: {vision: {fallback_chain: [{base_url: []}]}}",
        b"fallback_providers: [{provider: openai, model: []}]",
    ],
    ids=[
        "plugins",
        "auxiliary",
        "fallback",
        "provider",
        "route-provider",
        "route-enabled",
        "route-chain",
        "fallback-model",
    ],
)
def test_invalid_config_shape_cannot_opt_out(profile, bad_config):
    policy_of(profile).write_bytes(b'{"policy":"off"}')
    (profile.home / "config.yaml").write_bytes(bad_config)
    with pytest.raises(MordredSessionRefused):
        run_provider(profile)


def test_explicit_custom_config_leaf_is_part_of_runtime_decision(profile):
    custom = profile.home / "settings.yaml"
    custom.write_bytes(b"[]")
    custom.chmod(0o600)
    with pytest.raises(MordredSessionRefused):
        enforce.check_runtime_provider(
            policy_mode="off",
            policy_json_path=policy_of(profile),
            config_path=custom,
            active_provider="openai",
            audit=Audit(),
        )


def test_unexpected_checked_reader_failure_escapes_hermes_wrapper(profile, monkeypatch):
    def broken(paths):
        raise RuntimeError("cleanup could not be completed")

    monkeypatch.setattr(_windows_policy, "read_canonical_snapshot", broken)
    with pytest.raises(MordredSessionRefused):
        try:  # noqa: SIM105 -- reproduce Hermes hook swallowing boundary.
            run_provider(profile)
        except Exception:
            pass


@pytest.mark.parametrize("nested", [False, True], ids=["single", "nested"])
def test_auxiliary_decision_reads_one_generation_per_call(profile, monkeypatch, nested):
    """Mode, endpoint and grant of one decision (nested resolvers included) share one read."""
    original = _windows_policy.read_canonical_snapshot
    reads = []

    def reader(paths):
        reads.append(paths)
        return original(paths)

    monkeypatch.setattr(_windows_policy, "read_canonical_snapshot", reader)
    module = SimpleNamespace(_get_cached_client=lambda provider: (CLOUD, "model"))
    module.resolve_provider_client = lambda provider: module._get_cached_client(provider)
    names = ("_get_cached_client", "resolve_provider_client") if nested else ("resolve_provider_client",)
    wrap(monkeypatch, module, policy_of(profile), *names)
    assert module.resolve_provider_client("openai") == (CLOUD, "model")
    assert len(reads) == 1
    assert module.resolve_provider_client("openai") == (CLOUD, "model")
    assert len(reads) == 2


def test_copied_resolver_context_cannot_reuse_completed_admission(profile, monkeypatch):
    from contextvars import copy_context

    contexts = []
    policy = policy_of(profile)

    def resolve(provider):
        contexts.append(copy_context())
        return CLOUD, "model"

    module = SimpleNamespace(resolve=resolve)
    wrap(monkeypatch, module, policy, "resolve")
    module.resolve("openai")
    mark_pending(policy)
    with pytest.raises(MordredSessionRefused):
        contexts[0].run(module.resolve, "openai")
    assert len(contexts) == 1


def test_reentrant_public_resolver_requires_fresh_admission(profile, monkeypatch):
    policy = policy_of(profile)
    calls = []
    module = SimpleNamespace()

    def resolve(provider):
        calls.append(provider)
        if len(calls) == 1:
            mark_pending(policy)
            return module.resolve_provider_client(provider)
        return CLOUD, "model"

    module.resolve_provider_client = resolve
    wrap(monkeypatch, module, policy, "resolve_provider_client")
    with pytest.raises(MordredSessionRefused):
        module.resolve_provider_client("openai")
    assert calls == ["openai"]


def _from_async_task(module):
    import asyncio

    async def other_task():
        return module._get_cached_client("openai")

    return asyncio.run(other_task())


def _from_thread(module):
    from concurrent.futures import ThreadPoolExecutor
    from contextvars import copy_context

    copied = copy_context()
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(copied.run, module._get_cached_client, "openai").result(timeout=10)


@pytest.mark.parametrize("borrow", [_from_async_task, _from_thread], ids=["async-task", "thread"])
def test_another_task_cannot_borrow_active_resolver_admission(profile, monkeypatch, borrow):
    """The outer resolver damages the pair, then another task/thread calls the inner one."""
    policy = policy_of(profile)
    module = SimpleNamespace(_get_cached_client=lambda provider: (CLOUD, "model"))

    def resolve(provider):
        mark_pending(policy)
        return borrow(module)

    module.resolve_provider_client = resolve
    wrap(monkeypatch, module, policy, "_get_cached_client", "resolve_provider_client")
    with pytest.raises(MordredSessionRefused):
        module.resolve_provider_client("openai")


def test_audit_callback_cannot_reuse_outer_cache_admission(profile, monkeypatch):
    policy = policy_of(profile)
    local = SimpleNamespace(base_url="http://localhost:1234/v1")
    module = SimpleNamespace(_get_cached_client=lambda provider: (local if provider == "mordred-local" else CLOUD, "m"))
    module.resolve_provider_client = lambda provider: module._get_cached_client(provider)

    def probe(endpoint):
        mark_pending(policy)
        module._get_cached_client("openai")

    monkeypatch.setattr(auxiliary_guard, "_memoized_health_probe", probe)
    wrap(monkeypatch, module, policy, "_get_cached_client", "resolve_provider_client")
    with pytest.raises(MordredSessionRefused):
        module.resolve_provider_client("mordred-local")


def test_automatic_disk_provider_is_unknown_without_unchecked_auth(profile, monkeypatch):
    (profile.home / "config.yaml").write_bytes(b"model: {provider: auto}")
    audit = Audit()
    point_registration(monkeypatch, profile, lambda path: audit)
    monkeypatch.setattr(local_adapter, "register_provider", lambda profile: None)
    llm_guard._registration._on_session_start_enforce()
    assert any(entry.get("reason") == "mordred.degraded.no_resolved_provider" for entry in audit.entries)


def test_unicode_fold_collision_does_not_share_another_profiles_grant(profile, monkeypatch):
    from dataclasses import replace

    snapshot = _windows_policy.read_canonical_snapshot(profile)
    first = profile.home.parent / "ßhome" / "mordred" / "policy.json"
    second = profile.home.parent / "sshome" / "mordred" / "policy.json"
    refused = replace(snapshot, policy=replace(snapshot.policy, data=b'{"policy":"strict"}'))
    monkeypatch.setattr(
        _windows_policy, "read_canonical_snapshot", lambda paths: snapshot if paths.home.name == "ßhome" else refused
    )
    module = SimpleNamespace(_get_cached_client=lambda provider: (CLOUD, "model"))
    module.resolve_provider_client = lambda provider: module._get_cached_client(provider)
    wrap(monkeypatch, module, second, "_get_cached_client")
    wrap(monkeypatch, module, first, "resolve_provider_client")
    with pytest.raises(MordredSessionRefused):
        module.resolve_provider_client("openai")


@pytest.mark.parametrize("field", ["base_url", "default", "model"])
@pytest.mark.parametrize("value", [[], {}, False, 0], ids=["list", "object", "boolean", "number"])
def test_malformed_main_model_fields_refuse_before_off_mode_exit(profile, field, value):
    config = json.dumps({"model": {"provider": "openai", field: value}}).encode()
    policy_of(profile).write_bytes(b'{"policy":"off"}')
    target = profile.home / "config.yaml"
    target.write_bytes(config)
    with pytest.raises(MordredSessionRefused):
        run_provider(profile)
    assert target.read_bytes() == config


@pytest.mark.parametrize("field", ["base_url", "default", "model"])
@pytest.mark.parametrize("value", [None, "", "https://api.openai.com/v1"], ids=["unset", "empty", "string"])
def test_main_model_string_and_unset_fields_keep_off_mode(profile, field, value):
    policy_of(profile).write_bytes(b'{"policy":"off"}')
    (profile.home / "config.yaml").write_bytes(json.dumps({"model": {"provider": "openai", field: value}}).encode())
    run_provider(profile)


SECRET = "mordred-c8-llm-secret-bytes"


def exception_chain(error: BaseException) -> list[BaseException]:
    """Every exception reachable through ``__cause__`` and ``__context__``."""
    seen: list[BaseException] = []
    pending: list[BaseException | None] = [error]
    while pending:
        current = pending.pop()
        if current is None or any(current is known for known in seen):
            continue
        seen.append(current)
        pending.extend([current.__cause__, current.__context__])
    return seen


def damage_profile(profile, monkeypatch, damage):
    """Fail the checked read with ``SECRET`` in the exception or the document bytes."""
    original = RuntimeError(SECRET)
    if damage == "reader":

        def broken(paths):
            raise original

        monkeypatch.setattr(_windows_policy, "read_canonical_snapshot", broken)
    elif damage == "policy-parser":
        policy_of(profile).write_bytes(b'{"policy": "strict", "x": "' + SECRET.encode())
    else:
        (profile.home / "config.yaml").write_bytes(b'plugins: {mordred_llm_guard: "' + SECRET.encode())
    return original


@pytest.mark.parametrize("damage", ["reader", "policy-parser", "config-parser"])
def test_policy_refusal_retains_no_raw_exception_context(profile, monkeypatch, damage):
    damage_profile(profile, monkeypatch, damage)
    with pytest.raises(MordredSessionRefused) as caught:
        _windows_policy.read_decision(
            profile.home / "mordred" / profile.policy_name, profile.home / profile.config_name
        )
    refusal = caught.value
    assert refusal.__context__ is None
    assert refusal.__cause__ is None
    assert refusal.__suppress_context__ is True
    message = str(refusal)
    assert SECRET not in message
    assert message.startswith(
        "Mordred refuses this LLM operation because canonical Windows policy/config could not be safely read ("
    )
    assert message.endswith("). Inspect the profile and recover configuration.")
    if damage == "reader":
        assert "(RuntimeError)" in message


@pytest.mark.parametrize("damage", ["reader", "policy-parser", "config-parser"])
def test_hook_policy_refusal_chain_retains_no_original_exception(profile, monkeypatch, damage):
    original = damage_profile(profile, monkeypatch, damage)
    with pytest.raises(MordredSessionRefused) as caught:
        run_provider(profile)
    chain = exception_chain(caught.value)
    assert all(link is not original for link in chain)
    assert all(type(link) is MordredSessionRefused for link in chain)
    assert all(SECRET not in str(link) for link in chain)


def test_audit_refusal_retains_no_raw_exception_context(monkeypatch, tmp_path):
    def broken(path):
        raise OSError(SECRET)

    _set_platform(monkeypatch, "win32")
    with pytest.raises(MordredSessionRefused) as caught:
        _windows_policy.guarded_audit_factory(broken, tmp_path / "audit.log")
    refusal = caught.value
    assert refusal.__context__ is None
    assert refusal.__cause__ is None
    assert str(refusal) == "Mordred refuses this LLM operation because audit initialization failed."


def test_audit_factory_failure_still_reraises_original_off_windows(monkeypatch, tmp_path):
    original = OSError(SECRET)

    def broken(path):
        raise original

    _set_platform(monkeypatch, "linux")
    with pytest.raises(OSError) as caught:
        _windows_policy.guarded_audit_factory(broken, tmp_path / "audit.log")
    assert caught.value is original


@native
@pytest.mark.parametrize("damage", ["config-acl", "policy-acl", "hardlink", "pending"])
def test_native_warmed_grants_refuse_changed_admission(shared_home, damage):
    paths = CanonicalPaths(shared_home)
    # Preserve the existing upstream-style inherited descriptor on a no-op write.
    config = shared_home / "config.yaml"
    config.write_bytes(b"{}")
    parent_before = descriptor(shared_home)
    config_before = descriptor(config)
    publish(paths, PROMPT_ONCE, b"{}", create=True)
    assert descriptor(config) == config_before
    policy = policy_of(paths)
    enforce._reset_state()
    auxiliary_guard.reset_caches()

    def request():
        run_provider(paths, prompt_fn=lambda provider: True)

    request()
    auxiliary_guard._guard_inputs(policy)
    before = policy.read_bytes(), config.read_bytes()
    damaged_path = config if damage == "config-acl" else policy
    if damage.endswith("acl"):
        subprocess.run(["icacls.exe", str(damaged_path), "/grant", "*S-1-1-0:(R)"], capture_output=True, check=True)
    elif damage == "hardlink":
        os.link(config, shared_home / "copy.yaml")
    else:
        policy.with_name(".policy-write.pending").write_bytes(b"interrupted")
    damaged_acl = descriptor(damaged_path)
    with pytest.raises(MordredSessionRefused):
        request()
    with pytest.raises(MordredSessionRefused):
        auxiliary_guard._guard_inputs(policy)
    assert (policy.read_bytes(), config.read_bytes()) == before
    assert descriptor(damaged_path) == damaged_acl
    assert descriptor(shared_home) == parent_before
