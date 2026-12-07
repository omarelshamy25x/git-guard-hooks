#!/usr/bin/env python3
"""Block a git command that would commit something shaped like a credential.

Reads the hook event on standard input. When the command is a ``git add`` or ``git commit`` and
either the command line itself or a file it is adding holds something that looks like a key, the
hook exits 2 and says what it found and where.

This is a shape test, not a secret scanner. It catches the accident, not a determined leak.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hook_io import block, command, read_event  # noqa: E402

#: Shapes that are a credential in practice. Each one is anchored so a word like "sk-learn" in
#: prose does not trip it.
SECRET_SHAPES = (
    ("OpenAI-style key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{12,}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}")),
)

#: Files that are never worth scanning: they are the tooling, not the change.
SKIP_SUFFIXES = (".lock", ".min.js", ".png", ".jpg", ".gif", ".zip", ".pdf", ".woff", ".woff2")

#: The largest file this hook will read. A bigger one is not a place a key gets pasted.
MAX_BYTES = 2 * 1024 * 1024
# Seconds the hook waits for git when it lists the staged files.
GIT_TIMEOUT = 3


def find_secrets(text: str) -> list:
    """Every credential shape in ``text``, as ``(name, sample)`` pairs.

    The sample is cut to the first twelve characters, so the hook's own output never repeats a
    whole key into a transcript.
    """
    found = []
    for name, pattern in SECRET_SHAPES:
        match = pattern.search(text)
        if match:
            found.append((name, match.group()[:12] + "..."))
    return found


#: The git subcommands this hook cares to name. A flag such as ``-C repo`` takes a value that
#: is not a subcommand, so the tokens are matched against this set rather than by position.
SUBCOMMANDS = frozenset(
    (
        "add", "commit", "stage", "push", "pull", "fetch", "merge", "rebase", "reset",
        "checkout", "switch", "restore", "status", "diff", "log", "tag", "stash", "clone",
    )
)


def git_subcommand(cmd: str) -> str:
    """The git subcommand in ``cmd``, or an empty string when it is not a git command."""
    try:
        parts = shlex.split(cmd)
    except ValueError:
        parts = cmd.split()
    for index, part in enumerate(parts):
        if os.path.basename(part) == "git":
            for token in parts[index + 1 :]:
                if token in SUBCOMMANDS:
                    return token
            return ""
    return ""


def paths_in(cmd: str) -> list:
    """The arguments of a git command that look like paths and exist on disk."""
    try:
        parts = shlex.split(cmd)
    except ValueError:
        return []
    found = []
    for part in parts[1:]:
        if part.startswith("-") or part in ("git", "add", "commit", "stage"):
            continue
        if os.path.isfile(part):
            found.append(part)
    return found

def staged_paths() -> list:
    """Files already staged in the current repository, as paths that exist on disk.

    A plain ``git commit`` names no files, so what is staged is the only place a key can hide.
    Any failure (not a repository, git missing, a slow repository) returns an empty list, so the
    hook falls back to what it did before and never blocks a command because git misbehaved.
    """
    try:
        top = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=GIT_TIMEOUT,
        )
        if top.returncode != 0:
            return []
        root = top.stdout.strip()
        diff = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
            capture_output=True, text=True, timeout=GIT_TIMEOUT, cwd=root,
        )
        if diff.returncode != 0:
            return []
    except (OSError, subprocess.SubprocessError):
        return []
    paths = (os.path.join(root, line) for line in diff.stdout.splitlines() if line)
    return [path for path in paths if os.path.isfile(path)]


def scan(cmd: str, extra_paths=()) -> list:
    """Everything the command would put into a commit that looks like a credential."""
    findings = []
    for name, sample in find_secrets(cmd):
        findings.append(("the command line", name, sample))
    for path in dict.fromkeys(list(paths_in(cmd)) + list(extra_paths)):
        if path.endswith(SKIP_SUFFIXES):
            continue
        try:
            if os.path.getsize(path) > MAX_BYTES:
                continue
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            continue
        for name, sample in find_secrets(text):
            findings.append((path, name, sample))
    return findings


def main() -> int:
    cmd = command(read_event())
    subcommand = git_subcommand(cmd)
    if subcommand not in ("add", "commit", "stage"):
        return 0
    findings = scan(cmd, staged_paths() if subcommand == "commit" else ())
    if not findings:
        return 0
    lines = ["Blocked: this git command would commit something that looks like a credential."]
    for where, name, sample in findings:
        lines.append("  %s in %s (%s)" % (name, where, sample))
    lines.append("Move it to an environment variable or a secret store, then run the command again.")
    return block("\n".join(lines))


if __name__ == "__main__":
    raise SystemExit(main())
