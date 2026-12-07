# Changelog

## Unreleased

- `block_secrets.py` also scans the files staged for a plain `git commit`, not only the
  paths the command names, so a key staged earlier is blocked. `git commit -a` still scans
  only what the command names.

## 0.1.0

- `block_secrets.py` blocks a `git add` or `git commit` whose command line, or a file it names,
  holds something shaped like a credential, and prints only the first twelve characters of it.
- `guard_push.py` blocks a bare `git push --force`, naming `--force-with-lease`, and blocks
  `--no-verify` on commit, push, merge and rebase.
- `check_written_file.py` flags a written file with a byte order mark where a parser reads it, or
  with mixed tabs and spaces, and names the lines.
- `hooks.json` wires the three into `PreToolUse` on `Bash` and `PostToolUse` on `Write|Edit`.
- Tests run each script with a JSON event on standard input and read the exit code back.
