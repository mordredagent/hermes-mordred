"""Keep maintained Markdown links inside the repository valid."""

from __future__ import annotations

import html
import re
import subprocess
import unicodedata
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]

_EXCLUDED_DIRS = {".claude", ".git", ".pytest_cache", ".venv"}
_INLINE_LINK_RE = re.compile(r"!?\[[^\]\n]*\]\(\s*(?:<(?P<angle>[^>]+)>|(?P<plain>[^\s)]+))")
_REFERENCE_LINK_RE = re.compile(
    r"^\s*\[[^\]\n]+\]:\s*(?:<(?P<angle>[^>]+)>|(?P<plain>\S+))",
    re.MULTILINE,
)
_HTML_LINK_RE = re.compile(r"\bhref=[\"'](?P<target>[^\"']+)[\"']", re.IGNORECASE)
_EXPLICIT_ANCHOR_RE = re.compile(
    r"<a\s+[^>]*(?:id|name)=[\"'](?P<anchor>[^\"']+)[\"'][^>]*>",
    re.IGNORECASE,
)
_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(?P<title>.+?)\s*#*\s*$", re.MULTILINE)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


_REMOVED_DOC_NAMES = {
    "docs/superpowers",
    "PLAN.md",
    "ROADMAP.md",
    "SLACK_E2E.md",
    "TODO.md",
    "UBUNTU_MANUAL_INSTALL_NOTES.md",
    "VALIDATION_LOG.md",
    "WINDOWS_FEASIBILITY.md",
    "MIGRATION.md",
    "HARNESS_PRIVACY.md",
    "KEYVAULT_BACKENDS.md",
    "SECRETS_ENV_ENCRYPTION.md",
    "HERMES_BASICS.md",
    "hermes/DESIGN.md",
    "hermes/STRUCTURE.md",
    "SPEC.md",
    "POLICY.md",
    "PATHS.md",
    "HOOK_PAYLOADS.md",
    "UPSTREAM.md",
    "STATE_DB_ENCRYPTION.md",
    "WINDOWS_CONFIG_IO.md",
    "WINDOWS_AUDIT_IO.md",
    "setup.md",
    "CI.md",
    "docs/dev",
    "docs/user",
    "QUICKSTART.md",
    "TELEGRAM.md",
    "EXTENSION.md",
}

_JAPANESE_OR_CJK_RE = re.compile(r"[\u3040-\u30ff\u3400-\u9fff]")
_TEXT_SUFFIXES = {".json", ".md", ".py", ".sh", ".toml", ".yaml", ".yml"}


def _git_visible_files(root: Path) -> list[Path]:
    """Return tracked and non-ignored untracked files when Git is available."""
    try:
        result = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        result = None

    if result is not None and result.returncode == 0:
        candidates = (root / relative for relative in result.stdout.split("\0") if relative)
    else:
        # Source archives may not include .git. Their contents are already
        # selected by the package manifest, so a filesystem fallback is safe.
        candidates = root.rglob("*")

    return [
        path
        for path in sorted(candidates)
        if path.is_file() and not any(part in _EXCLUDED_DIRS for part in path.relative_to(root).parts)
    ]


def _markdown_files() -> list[Path]:
    return [path for path in _git_visible_files(ROOT) if path.suffix == ".md"]


def _repository_text_files() -> list[Path]:
    return [path for path in _git_visible_files(ROOT) if path.suffix in _TEXT_SUFFIXES]


def _without_fenced_code(text: str) -> str:
    """Blank fenced blocks while retaining line numbers for diagnostics."""
    output: list[str] = []
    fence: str | None = None
    for line in text.splitlines(keepends=True):
        marker = line.lstrip()[:3]
        if marker in {"```", "~~~"}:
            fence = None if fence == marker else marker if fence is None else fence
            output.append("\n" if line.endswith("\n") else "")
        elif fence is None:
            output.append(line)
        else:
            output.append("\n" if line.endswith("\n") else "")
    return "".join(output)


def _destinations(text: str) -> list[tuple[int, str]]:
    visible = _without_fenced_code(text)
    found: list[tuple[int, str]] = []
    for pattern in (_INLINE_LINK_RE, _REFERENCE_LINK_RE):
        for match in pattern.finditer(visible):
            target = match.group("angle") or match.group("plain")
            found.append((visible.count("\n", 0, match.start()) + 1, target))
    for match in _HTML_LINK_RE.finditer(visible):
        found.append((visible.count("\n", 0, match.start()) + 1, match.group("target")))
    return found


def _github_slug(title: str) -> str:
    title = html.unescape(re.sub(r"<[^>]+>", "", title)).lower()
    title = re.sub(r"[`*_~]", "", title)
    chars = [char for char in title if char in {"-", "_", " "} or unicodedata.category(char)[0] in {"L", "N"}]
    return "".join(chars).strip().replace(" ", "-")


def _anchors(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8")
    anchors = {html.unescape(match.group("anchor")) for match in _EXPLICIT_ANCHOR_RE.finditer(text)}
    occurrences: dict[str, int] = {}
    for match in _HEADING_RE.finditer(_without_fenced_code(text)):
        base = _github_slug(match.group("title"))
        index = occurrences.get(base, 0)
        occurrences[base] = index + 1
        anchors.add(base if index == 0 else f"{base}-{index}")
    return anchors


def _local_target(source: Path, destination: str) -> tuple[Path, str] | None:
    destination = html.unescape(destination.strip())
    if not destination or destination.startswith("//") or _SCHEME_RE.match(destination):
        return None

    path_text, _, fragment = destination.partition("#")
    path_text = unquote(path_text.partition("?")[0])
    if not path_text:
        target = source
    elif path_text.startswith("/"):
        target = ROOT / path_text.lstrip("/")
    else:
        target = source.parent / path_text
    return target.resolve(), unquote(fragment)


def test_local_markdown_links_resolve() -> None:
    failures: list[str] = []
    root = ROOT.resolve()

    for source in _markdown_files():
        text = source.read_text(encoding="utf-8")
        for line, destination in _destinations(text):
            resolved = _local_target(source, destination)
            if resolved is None:
                continue
            target, fragment = resolved
            label = f"{source.relative_to(ROOT)}:{line}: {destination}"
            try:
                target.relative_to(root)
            except ValueError:
                failures.append(f"{label} escapes the repository")
                continue
            if not target.exists():
                failures.append(f"{label} does not exist")
                continue
            if fragment and target.is_file() and target.suffix.lower() == ".md" and fragment not in _anchors(target):
                failures.append(f"{label} has no matching anchor")

    assert not failures, "broken local Markdown links:\n" + "\n".join(failures)


def test_repository_scan_excludes_ignored_files_but_keeps_untracked_files(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / ".gitignore").write_text("ignored.md\n.idea/\n", encoding="utf-8")
    (tmp_path / "ignored.md").write_text("local notes\n", encoding="utf-8")
    (tmp_path / "visible.md").write_text("review me\n", encoding="utf-8")
    editor_dir = tmp_path / ".idea"
    editor_dir.mkdir()
    (editor_dir / "scratch.md").write_text("local scratch\n", encoding="utf-8")

    visible = {path.relative_to(tmp_path) for path in _git_visible_files(tmp_path)}

    assert Path("visible.md") in visible
    assert Path(".gitignore") in visible
    assert Path("ignored.md") not in visible
    assert Path(".idea/scratch.md") not in visible


def test_removed_documents_are_not_referenced() -> None:
    failures: list[str] = []
    for path in _repository_text_files():
        if path.resolve() == Path(__file__).resolve():
            continue
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for removed in _REMOVED_DOC_NAMES:
                if removed in line:
                    failures.append(f"{path.relative_to(ROOT)}:{line_no}: {removed}")
    assert not failures, "references to removed documents:\n" + "\n".join(failures)


def test_setup_guides_include_agent_memory_encryption() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    readme_setup = readme.split("### Use it", 1)[1].split("### Verify discovery", 1)[0]
    usage = (ROOT / "docs" / "USAGE.md").read_text(encoding="utf-8")
    usage_setup = usage.split("## First run", 1)[1].split("## Recovery material and backups", 1)[0]

    for name, section in {
        "README.md": readme_setup,
        "docs/USAGE.md": usage_setup,
    }.items():
        assert "encryption enable memory" in section, f"{name} setup sequence omits memory encryption"


def test_maintained_docs_do_not_embed_a_developer_home_path() -> None:
    failures = [
        str(path.relative_to(ROOT)) for path in _markdown_files() if "/Users/" in path.read_text(encoding="utf-8")
    ]
    assert not failures, f"developer-specific absolute paths in docs: {failures}"


def test_maintained_docs_contain_no_japanese_or_cjk_text() -> None:
    failures = [
        str(path.relative_to(ROOT))
        for path in _markdown_files()
        if _JAPANESE_OR_CJK_RE.search(path.read_text(encoding="utf-8"))
    ]
    assert not failures, f"non-English Japanese/CJK text in maintained docs: {failures}"
