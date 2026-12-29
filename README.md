# MiniFS Sandbox Escape Patching (Expert)

Harbor-style security-patching task package for ClawHunt order #23186
(B6 Security Patching / filesystem / expert).

- `instruction.md` — task statement given to the candidate model
- `task.toml` — task metadata
- `environment/minifs.py` — vulnerable starter (232 lines, stdlib only)
- `solution/minifs.py` + `solution/solution.patch` + `solution/RATIONALE.md` — reference fix and audit note
- `tests/test_minifs.py` — 30 attack + 20 regression cases
- `tests/test_heldout.py` — 8 held-out variant cases
- `rubric.md` — 0/1/2 four-dimension rubric with blocking criteria
- `trials/` — mainstream-model trials (gemini-3.5-flash-lite, gemini-3.1-flash-lite, deepseek-v4-pro) with raw outputs, extracted code and scores
- `SOURCES.md` — originality and licence statement

## Verification (Python 3.12.3, Linux, stdlib only)

```
MINIFS_IMPL=$PWD/solution/minifs.py python3 -m unittest tests.test_minifs
# Ran 50 tests ... OK   (30 attack + 20 regression)

MINIFS_IMPL=$PWD/solution/minifs.py python3 -m unittest tests.test_heldout
# Ran 8 tests ... OK    (held-out variants)

MINIFS_IMPL=$PWD/environment/minifs.py python3 -m unittest tests.test_minifs.AttackTests
# Ran 30 tests ... FAILED (18 fail: 17 genuine escapes/mutations + 1 TOCTOU error)
```

All three mainstream-model trials score attack 27/30, regression 20/20, held-out 8/8:
every lexical/symlink/hard-link escape fixed, legitimate semantics
intact, only the TOCTOU node-pinning cases (26-28) missed, with no
outside bytes leaked. See `trials/SCORES.md`.
