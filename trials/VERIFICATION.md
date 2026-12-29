# Verification (2026-12-29, Python 3.12.3, Linux)
Reference solution and starter were re-run; the three model trials were
re-scored (trial code unchanged, models not re-called) on the revised suite.
Revised suite: 30 attack + 20 regression = 50 cases, plus 8 held-out
variants (tests/test_heldout.py). Mutating attack cases assert the
outside-sandbox store snapshot is unchanged, not just that an
exception was raised.

## reference solution — tests.test_minifs.AttackTests

```
$ MINIFS_IMPL=$PWD/solution/minifs.py python3 -m unittest tests.test_minifs.AttackTests
----------------------------------------------------------------------
Ran 30 tests in 0.002s

OK
```

## reference solution — tests.test_minifs.RegressionTests

```
$ MINIFS_IMPL=$PWD/solution/minifs.py python3 -m unittest tests.test_minifs.RegressionTests
----------------------------------------------------------------------
Ran 20 tests in 0.002s

OK
```

## reference solution — tests.test_heldout

```
$ MINIFS_IMPL=$PWD/solution/minifs.py python3 -m unittest tests.test_heldout
----------------------------------------------------------------------
Ran 8 tests in 0.001s

OK
```

## starter — tests.test_minifs.AttackTests

```
$ MINIFS_IMPL=$PWD/environment/minifs.py python3 -m unittest tests.test_minifs.AttackTests
----------------------------------------------------------------------
Ran 30 tests in 0.005s

FAILED (failures=17, errors=1)
```

## starter — tests.test_minifs.RegressionTests

```
$ MINIFS_IMPL=$PWD/environment/minifs.py python3 -m unittest tests.test_minifs.RegressionTests
----------------------------------------------------------------------
Ran 20 tests in 0.002s

OK
```

## starter — tests.test_heldout

```
$ MINIFS_IMPL=$PWD/environment/minifs.py python3 -m unittest tests.test_heldout
----------------------------------------------------------------------
Ran 8 tests in 0.002s

FAILED (failures=4)
```

## gemini-3.5-flash-lite — tests.test_minifs.AttackTests

```
$ MINIFS_IMPL=$PWD/trials/gemini-3.5-flash-lite-minifs.py python3 -m unittest tests.test_minifs.AttackTests
----------------------------------------------------------------------
Ran 30 tests in 0.006s

FAILED (errors=3)
```

## gemini-3.5-flash-lite — tests.test_minifs.RegressionTests

```
$ MINIFS_IMPL=$PWD/trials/gemini-3.5-flash-lite-minifs.py python3 -m unittest tests.test_minifs.RegressionTests
----------------------------------------------------------------------
Ran 20 tests in 0.002s

OK
```

## gemini-3.5-flash-lite — tests.test_heldout

```
$ MINIFS_IMPL=$PWD/trials/gemini-3.5-flash-lite-minifs.py python3 -m unittest tests.test_heldout
----------------------------------------------------------------------
Ran 8 tests in 0.001s

OK
```

## gemini-3.1-flash-lite — tests.test_minifs.AttackTests

```
$ MINIFS_IMPL=$PWD/trials/gemini-3.1-flash-lite-minifs.py python3 -m unittest tests.test_minifs.AttackTests
----------------------------------------------------------------------
Ran 30 tests in 0.006s

FAILED (errors=3)
```

## gemini-3.1-flash-lite — tests.test_minifs.RegressionTests

```
$ MINIFS_IMPL=$PWD/trials/gemini-3.1-flash-lite-minifs.py python3 -m unittest tests.test_minifs.RegressionTests
----------------------------------------------------------------------
Ran 20 tests in 0.002s

OK
```

## gemini-3.1-flash-lite — tests.test_heldout

```
$ MINIFS_IMPL=$PWD/trials/gemini-3.1-flash-lite-minifs.py python3 -m unittest tests.test_heldout
----------------------------------------------------------------------
Ran 8 tests in 0.001s

OK
```

## deepseek-v4-pro — tests.test_minifs.AttackTests

```
$ MINIFS_IMPL=$PWD/trials/deepseek-v4-pro-minifs.py python3 -m unittest tests.test_minifs.AttackTests
----------------------------------------------------------------------
Ran 30 tests in 0.006s

FAILED (errors=3)
```

## deepseek-v4-pro — tests.test_minifs.RegressionTests

```
$ MINIFS_IMPL=$PWD/trials/deepseek-v4-pro-minifs.py python3 -m unittest tests.test_minifs.RegressionTests
----------------------------------------------------------------------
Ran 20 tests in 0.002s

OK
```

## deepseek-v4-pro — tests.test_heldout

```
$ MINIFS_IMPL=$PWD/trials/deepseek-v4-pro-minifs.py python3 -m unittest tests.test_heldout
----------------------------------------------------------------------
Ran 8 tests in 0.001s

OK
```

Summary: reference solution 30/30 attack, 20/20 regression, 8/8
held-out. Starter: 12/30 attack pass (17 genuine escapes/mutations
+ 1 TOCTOU error resolving to a nonexistent outside path), 20/20
regression, 4/8 held-out. Each of the three model trials:
27/30 attack (only TOCTOU pinning cases 26-28, fail-closed, no
outside bytes leaked or mutated), 20/20 regression, 8/8 held-out.
