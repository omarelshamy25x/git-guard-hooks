"""Tests for the hook scripts, the hook wiring and the plugin files.

The scripts are tested by running them the way Claude Code runs them: a JSON event on standard
input, and the exit code read back. What is not tested here is Claude Code calling them, which
needs the CLI; the README says so.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "git-guard-hooks"
HOOKS = PLUGIN / "hooks"
sys.path.insert(0, str(HOOKS))

import block_secrets  # noqa: E402
import check_written_file  # noqa: E402
import guard_push  # noqa: E402
import hook_io  # noqa: E402

ENV = dict(os.environ, PYTHONIOENCODING="utf-8")


def run(script, event):
    """Run a hook script with ``event`` on standard input, as Claude Code does."""
    return subprocess.run(
        [sys.executable, str(HOOKS / script)],
        input=json.dumps(event),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=ENV,
    )


def bash(command):
    return {"tool_name": "Bash", "tool_input": {"command": command}}


def write_event(path):
    return {"tool_name": "Write", "tool_input": {"file_path": str(path)}}


# --- the shared contract ---------------------------------------------------


def test_a_malformed_event_is_not_a_crash():
    out = subprocess.run(
        [sys.executable, str(HOOKS / "guard_push.py")],
        input="{not json",
        capture_output=True,
        encoding="utf-8",
        env=ENV,
    )
    assert out.returncode == 0


def test_the_helpers_read_the_documented_shape():
    event = {"tool_input": {"command": "ls", "file_path": "/tmp/x"}}
    assert hook_io.command(event) == "ls"
    assert hook_io.file_path(event) == "/tmp/x"
    assert hook_io.command({}) == ""
    assert hook_io.file_path({}) == ""


def test_block_returns_two_and_allow_returns_zero():
    assert hook_io.block("no") == 2
    assert hook_io.allow() == 0


# --- blocking a credential -------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "sk-" + "a" * 24,
        "ghp_" + "b" * 24,
        "AKIA" + "C" * 16,
        "xoxb-" + "d" * 12,
        "-----BEGIN RSA PRIVATE KEY-----",
        "AIza" + "e" * 35,
    ],
)
def test_a_credential_shape_is_found(text):
    assert block_secrets.find_secrets("token: " + text)


def test_ordinary_text_has_no_credential_shape():
    assert block_secrets.find_secrets("the task is to learn scikit-learn") == []


def test_the_finding_does_not_repeat_the_whole_key():
    (_, sample), = block_secrets.find_secrets("sk-" + "a" * 24)
    assert sample.endswith("...")
    assert len(sample) < 20


def test_the_git_subcommand_is_read_off_the_command():
    assert block_secrets.git_subcommand("git add .") == "add"
    assert block_secrets.git_subcommand("git -C repo commit -m x") == "commit"
    assert block_secrets.git_subcommand("ls -la") == ""


def test_a_file_being_added_is_scanned(tmp_path):
    secret_file = tmp_path / "config.py"
    secret_file.write_text('KEY = "sk-' + "a" * 24 + '"\n', encoding="utf-8")
    findings = block_secrets.scan("git add %s" % secret_file)
    assert findings
    assert str(secret_file) in findings[0][0]


def test_a_clean_file_being_added_is_allowed(tmp_path):
    clean = tmp_path / "module.py"
    clean.write_text("print('hello')\n", encoding="utf-8")
    assert block_secrets.scan("git add %s" % clean) == []


def test_the_hook_blocks_a_commit_carrying_a_key():
    out = run("block_secrets.py", bash('git commit -m "add sk-' + "a" * 24 + '"'))
    assert out.returncode == 2
    assert "credential" in out.stderr


def test_the_hook_allows_a_clean_commit():
    out = run("block_secrets.py", bash('git commit -m "fix the parser"'))
    assert out.returncode == 0


def test_the_hook_ignores_a_command_that_is_not_git():
    out = run("block_secrets.py", bash("grep -r sk-" + "a" * 24 + " ."))
    assert out.returncode == 0


# --- guarding the push -----------------------------------------------------


@pytest.mark.parametrize(
    "command",
    ["git push --force origin main", "git push -f origin main", "git push origin main --force"],
)
def test_a_bare_force_push_is_blocked(command):
    assert guard_push.check(command)


@pytest.mark.parametrize(
    "command",
    ["git push --force-with-lease origin main", "git push origin main", "git push --follow-tags", "ls -la"],
)
def test_everything_else_is_allowed(command):
    assert guard_push.check(command) == ""


def test_no_verify_is_blocked_on_commit_and_on_push():
    assert "no-verify" in guard_push.check("git commit --no-verify -m x")
    assert "no-verify" in guard_push.check("git push --no-verify origin main")


def test_the_hook_blocks_and_explains():
    out = run("guard_push.py", bash("git push --force origin main"))
    assert out.returncode == 2
    assert "force-with-lease" in out.stderr


def test_the_hook_lets_a_lease_push_through():
    out = run("guard_push.py", bash("git push --force-with-lease origin main"))
    assert out.returncode == 0


# --- checking a written file ----------------------------------------------


def test_a_byte_order_mark_in_a_python_file_is_reported(tmp_path):
    path = tmp_path / "module.py"
    path.write_bytes(b"\xef\xbb\xbfprint('hi')\n")
    assert any("byte order mark" in item for item in check_written_file.problems(str(path)))


def test_a_byte_order_mark_in_a_markdown_file_is_not_reported(tmp_path):
    path = tmp_path / "notes.md"
    path.write_bytes(b"\xef\xbb\xbf# Title\n")
    assert check_written_file.problems(str(path)) == []


def test_mixed_indentation_is_reported_with_its_lines(tmp_path):
    path = tmp_path / "module.py"
    path.write_text("def f():\n    x = 1\n \ty = 2\n", encoding="utf-8")
    found = check_written_file.problems(str(path))
    assert found
    assert "3" in found[0]


def test_a_clean_file_is_not_reported(tmp_path):
    path = tmp_path / "module.py"
    path.write_text("def f():\n    return 1\n", encoding="utf-8")
    assert check_written_file.problems(str(path)) == []


def test_a_missing_file_is_not_reported(tmp_path):
    assert check_written_file.problems(str(tmp_path / "nope.py")) == []


def test_line_numbers_are_compressed():
    assert check_written_file._ranges([3, 7, 8, 9, 12]) == "3, 7-9, 12"
    assert check_written_file._ranges([5]) == "5"


def test_the_hook_blocks_a_file_that_will_break_a_parser(tmp_path):
    path = tmp_path / "data.json"
    path.write_bytes(b'\xef\xbb\xbf{"a": 1}\n')
    out = run("check_written_file.py", write_event(path))
    assert out.returncode == 2
    assert "byte order mark" in out.stderr


def test_the_hook_allows_a_clean_file(tmp_path):
    path = tmp_path / "data.json"
    path.write_text('{"a": 1}\n', encoding="utf-8")
    assert run("check_written_file.py", write_event(path)).returncode == 0


def test_an_event_with_no_path_is_allowed():
    assert run("check_written_file.py", {"tool_input": {}}).returncode == 0


# --- the wiring ------------------------------------------------------------


def load_hooks():
    return json.loads((HOOKS / "hooks.json").read_text(encoding="utf-8"))


def test_the_hooks_file_has_a_description_and_hooks():
    data = load_hooks()
    assert data["description"]
    assert data["hooks"]


def test_every_event_is_one_claude_code_documents():
    documented = {
        "SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure",
        "Notification", "SubagentStop", "Stop", "StopFailure", "PreCompact", "SessionEnd",
    }
    for event in load_hooks()["hooks"]:
        assert event in documented, event


def test_every_hook_points_at_a_script_that_exists():
    for groups in load_hooks()["hooks"].values():
        for group in groups:
            assert group["matcher"]
            for hook in group["hooks"]:
                assert hook["type"] == "command"
                name = hook["command"].split("hooks/")[-1].strip('"')
                assert (HOOKS / name).is_file(), name
                assert hook["timeout"] > 0


def test_the_matchers_are_tool_names():
    hooks = load_hooks()["hooks"]
    assert hooks["PreToolUse"][0]["matcher"] == "Bash"
    assert hooks["PostToolUse"][0]["matcher"] == "Write|Edit"


# --- the plugin files ------------------------------------------------------


def test_the_marketplace_points_at_a_real_plugin():
    data = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    assert data["owner"]["name"]
    for entry in data["plugins"]:
        assert (ROOT / entry["source"]).is_dir()
        assert (ROOT / entry["source"] / ".claude-plugin" / "plugin.json").is_file()


def test_the_manifest_matches_its_entry():
    manifest = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    entry = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))["plugins"][0]
    assert manifest["name"] == entry["name"]
    assert manifest["author"]["name"]


def test_the_names_borrow_no_brand():
    for path in (ROOT / ".claude-plugin" / "marketplace.json", PLUGIN / ".claude-plugin" / "plugin.json"):
        name = json.loads(path.read_text(encoding="utf-8"))["name"].lower()
        assert "claude" not in name and "anthropic" not in name


def _git_repo_with_staged(tmp_path, content):
    import shutil
    import subprocess

    if shutil.which("git") is None:
        import pytest

        pytest.skip("git is not installed")
    subprocess.run(["git", "init", "-q"], cwd=str(tmp_path), check=True)
    (tmp_path / "config.py").write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "config.py"], cwd=str(tmp_path), check=True)


def test_a_plain_commit_is_blocked_when_a_staged_file_holds_a_key(tmp_path, monkeypatch):
    _git_repo_with_staged(tmp_path, 'KEY = "sk-' + "a" * 24 + '"\n')
    monkeypatch.chdir(tmp_path)
    paths = block_secrets.staged_paths()
    assert paths
    assert block_secrets.scan('git commit -m "wip"', paths)


def test_a_plain_commit_is_allowed_when_the_staged_file_is_clean(tmp_path, monkeypatch):
    _git_repo_with_staged(tmp_path, "print('hello')\n")
    monkeypatch.chdir(tmp_path)
    paths = block_secrets.staged_paths()
    assert paths
    assert block_secrets.scan('git commit -m "wip"', paths) == []


def test_staged_paths_is_empty_outside_a_repository(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert block_secrets.staged_paths() == []


def test_the_hook_blocks_a_plain_commit_with_a_staged_key(tmp_path, monkeypatch):
    _git_repo_with_staged(tmp_path, 'KEY = "sk-' + "a" * 24 + '"\n')
    monkeypatch.chdir(tmp_path)
    assert run("block_secrets.py", bash('git commit -m "wip"')).returncode == 2


def test_the_hook_allows_a_plain_commit_with_a_clean_staged_file(tmp_path, monkeypatch):
    _git_repo_with_staged(tmp_path, "print('hello')\n")
    monkeypatch.chdir(tmp_path)
    assert run("block_secrets.py", bash('git commit -m "wip"')).returncode == 0
