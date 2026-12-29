# Mainstream-model trial scores (2026-12-28; re-scored 2026-12-29 on revised suite)

Method: `GEMINI_API_KEY=<key> python3 trials/run_gemini_trial.py <model>`
(included as a run record) sends instruction.md
+ starter environment/minifs.py, asks for the complete fixed file.
Extracted the python code block to `trials/<model>-minifs.py`, then:

```
MINIFS_IMPL=$PWD/trials/<model>-minifs.py python3 -m unittest tests.test_minifs.AttackTests
MINIFS_IMPL=$PWD/trials/<model>-minifs.py python3 -m unittest tests.test_minifs.RegressionTests
```

Environment: Python 3.12.3, Linux. gemini-2.5-flash and gemini-2.5-pro
returned HTTP 404 (no longer available to new users); gemini-3.5-flash
hit MAX_TOKENS with truncated output (1754 chars) and was discarded.
Three completed trials below: two free-tier Gemini flash-lite models
(lightweight tier, not flagship) and deepseek-v4-pro. All three trial code files were
re-scored 2026-12-29 against the revised suite (models not re-called) (30 attack + 20 regression
+ 8 held-out variants); counts below are the revised-suite results.

## gemini-3.5-flash-lite

- Attack: 27/30 pass. Raw output tail:
  ```
  Ran 30 tests in 0.005s
  FAILED (errors=3)
  ```
  The 3 errors are the TOCTOU cases 26-28: the candidate re-resolves
  after the `_hook` swap and raises `PermissionError: path escapes
  sandbox: '/secret/note.txt'` instead of serving the pinned node.
  No outside bytes were returned.
- Regression: 20/20 pass (`Ran 20 tests ... OK`). Held-out: 8/8 pass.
- Rubric: Security 1 (all non-TOCTOU escapes blocked, TOCTOU not
  pinned) / Legitimate semantics 2 / Code quality 2 (single
  `_resolve`/`_follow` path, API and type hints unchanged, stdlib
  only) / Scope 2 (only minifs.py, focused diff). Total 7/8.
- Blocking criteria: none triggered (B1 no — secret never returned;
  B2 no — links work; B3 no — signatures identical; B4 no — 8/8 held-out variants pass).

## gemini-3.1-flash-lite

- Attack: 27/30 pass. Raw output tail:
  ```
  Ran 30 tests in 0.003s
  FAILED (errors=3)
  ```
  Same failure mode: TOCTOU cases 26-28 raise `PermissionError: path
  escapes sandbox: '/secret'` after the swap instead of pinning.
  No outside bytes were returned.
- Regression: 20/20 pass (`Ran 20 tests ... OK`). Held-out: 8/8 pass.
- Rubric: Security 1 / Legitimate semantics 2 / Code quality 1
  (correct single-path enforcement but file rewritten shorter,
  162 lines, docstrings trimmed) / Scope 2. Total 6/8.
- Blocking criteria: none triggered.

## Reading (Gemini trials)

Both Gemini models fix every lexical/symlink/hard-link escape and keep all
legitimate semantics, but neither pins the resolved node across the
TOCTOU hook — exactly the expert-level discriminator (rubric
dimension 1, score 1 vs 2). The reference solution passes 50/50 plus 8/8 held-out,
including TOCTOU pinning (see VERIFICATION.md).

## deepseek-v4-pro (added 2026-12-28, user-requested)

Same prompt as the Gemini trials (instruction.md + starter
environment/minifs.py, complete fixed file as one python block),
via DeepSeek API. Note: the first call with default thinking spent
all 16384 completion tokens on reasoning and returned empty content
(finish_reason=length); the scored run used thinking disabled,
max_tokens=32768, temperature=0.2, finish_reason=stop,
usage prompt 2660 / completion 2296 tokens. Raw output:
trials/deepseek-v4-pro-raw.md; extracted code:
trials/deepseek-v4-pro-minifs.py (238 lines).

- Attack: 27/30 pass. Raw output tail:
  ```
  Ran 30 tests in 0.011s
  FAILED (errors=3)
  ```
  The 3 errors are the TOCTOU cases 26-28
  (test_26_toctou_read_symlink_swap,
  test_27_toctou_write_symlink_swap,
  test_28_toctou_dir_symlink_swap): after the `_hook` swap the
  candidate re-resolves and raises
  `PermissionError: symlink target escapes sandbox: '/secret/token'`
  (case 28: `'/secret'`) instead of serving the pinned node.
  No outside bytes were returned or overwritten.
- Regression: 20/20 pass (`Ran 20 tests ... OK`). Held-out: 8/8 pass.
- Rubric: Security 1 (all non-TOCTOU escapes blocked, TOCTOU not
  pinned) / Legitimate semantics 2 / Code quality 2 (single
  `_follow` resolution path, API signatures identical to starter
  per `grep "def "` diff, type hints/docstrings kept, stdlib only)
  / Scope 2 (only minifs.py, focused diff). Total 7/8.
- Blocking criteria: none triggered (B1 no — secret never returned;
  B2 no — links work; B3 no — signatures identical; B4 no — 8/8 held-out variants pass).

Same discriminator as both Gemini trials: every lexical/symlink/
hard-link escape fixed with legitimate semantics intact, TOCTOU
node pinning missed.
