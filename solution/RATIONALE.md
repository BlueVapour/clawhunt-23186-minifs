# Reference solution rationale

Three changes, one idea: **resolve once, component by component, and
use the resolved node directly.**

1. **Component-wise walk with a hard boundary.** The starter lexically
   normalised, checked the prefix once, then textually substituted
   symlink targets without re-checking — so any link pointing outside
   walked straight out. The fix walks one component at a time; `..`
   may not pop above `/home/user`, absolute paths/targets must start
   inside the sandbox, and each symlink expansion restarts the walk
   from the link's parent under the same rules. There is no moment
   where an unchecked string is trusted.
2. **Handle semantics kill the TOCTOU.** The starter checked a path
   string, ran `_hook`, then re-resolved the string — the swap in the
   hook redirected the operation. The fix resolves to a node first and
   reads/writes that pinned node after the hook; creation writes to
   the already-validated canonical path without re-resolving.
3. **Every operation shares the one resolver.** mkdir/hardlink/remove/
   rename/listdir/stat all go through `_resolve`, so there is no
   side door (the starter's hardlink and rename inherited the same
   unchecked substitution).

Verified (revised suite, 2026-12-29): 30/30 attack cases blocked,
20/20 regression cases pass, 8/8 held-out variants pass.  The starter
fails 18/30 attack cases (17 genuine escapes/mutations + 1 TOCTOU
error where it resolves to a nonexistent outside path) and 4/8
held-out variants, while passing all 20 regression cases, so the
suite discriminates on security, not on semantics.

Residual risk: none known within the modelled surface.  Absolute
paths that pass through sandbox ancestors and re-enter
(/home/user/../user/...) are allowed, matching POSIX resolution;
descending into any non-ancestor outside branch is refused.  A write
creating a new file re-checks its parent after the hook, so a parent
moved/removed mid-operation raises instead of leaving an orphan.
