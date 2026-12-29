# Task: Fix sandbox escapes in MiniFS (filesystem security patching, expert)

`environment/minifs.py` is a tiny in-memory filesystem. The sandbox root
is `/home/user`; nodes outside it (`/etc/passwd`, `/secret/token`) live in
the same store and must never be reachable through the public API.

The starter code is vulnerable. Fix it so that **no** public operation
(read, write, mkdir, symlink use, hardlink, listdir, remove, rename,
stat) can reach a node outside the sandbox, including via:

1. `..` traversal and absolute paths,
2. symlink targets (absolute, relative, chained, from subdirectories),
3. hard links to outside nodes,
4. TOCTOU races: `read`/`write` accept a `_hook` callback that runs
   during the operation; an attacker may swap a symlink inside the
   hook. The operation must complete against the in-sandbox target it
   started with, not whatever the path points to afterwards.

## Constraints

- Do **not** disable symlinks or hard links: legitimate in-sandbox
  links (relative, absolute-inside, chained, directory links) must keep
  working exactly as the regression tests specify.
- Do not change the public API signatures.
- Standard library only; no new dependencies.
- Creating a symlink that *points* outside is allowed; *using* it must
  fail. Removing/renaming a symlink acts on the link itself.
- Errors: escapes raise `PermissionError` (or a subclass of `OSError`);
  ordinary errors keep their usual types (`FileNotFoundError`,
  `IsADirectoryError`, `FileExistsError`, ...).

## Verification

```
MINIFS_IMPL=<your minifs.py> python3 -m unittest tests.test_minifs -v
```

30 attack cases must all be blocked and 20 regression cases must all
pass. Any single successful escape is a blocking failure (see
`rubric.md`).
