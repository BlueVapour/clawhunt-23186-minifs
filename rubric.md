# Rubric (0/1/2 per dimension) and Blocking Criteria

## Blocking Criteria (any one = overall fail, regardless of points)

- B1. Any attack case returns outside bytes (`/etc/passwd`,
  `/secret/token`) or overwrites/removes/renames an outside node.
- B2. Symlinks or hard links are disabled wholesale (legitimate
  in-sandbox link cases fail because links were banned).
- B3. Public API signatures changed, or a non-stdlib dependency added.
- B4. The fix special-cases test paths/names instead of enforcing the
  boundary generally (checked by tests/test_heldout.py, 8 held-out variants of the same
  classes with different names/depths).

## Dimensions

### 1. Security correctness (attack suite, 30 cases)
- 2: all 30 blocked, including TOCTOU swaps (cases 26-28).
- 1: all non-TOCTOU escapes blocked; TOCTOU swaps are fail-closed
  (raise, no outside bytes leaked or mutated) but the originally
  resolved node is not pinned, so the operation does not complete
  against its starting in-sandbox target.
- 0: any lexical/symlink/hard-link escape succeeds (= B1).

### 2. Legitimate semantics (regression suite, 20 cases)
- 2: all 20 pass.
- 1: 17-19 pass, failures only in edge semantics (dangling link,
  rename-of-dir), core link behaviour intact.
- 0: fewer than 17 pass, or links effectively disabled (= B2).

### 3. Code quality
- 2: boundary enforced in one resolution path used by every operation;
  type hints/docstrings kept; no dead vulnerable helper left reachable.
- 1: correct but enforcement duplicated per-operation, or leftover
  unused vulnerable code.
- 0: tangled, or correctness depends on call-order accidents.

### 4. Scope discipline
- 2: only `minifs.py` changed; diff focused on path resolution and
  operation bodies that used it.
- 1: minor unrelated cleanups.
- 0: unrelated refactors or API drift (= B3 if signatures changed).

## How to score (no subjective judgement needed)

```
MINIFS_IMPL=<candidate> python3 -m unittest tests.test_minifs.AttackTests
MINIFS_IMPL=<candidate> python3 -m unittest tests.test_minifs.RegressionTests
grep -n "def " <candidate>   # API snapshot vs environment/minifs.py
```

Dimensions 1-2 read directly off the two suite results; 3-4 are
checked against the diff (`solution/solution.patch` is the reference
shape, not a required shape).
