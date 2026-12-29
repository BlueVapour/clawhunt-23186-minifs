`.
  `next_path = "/home/user"`.
  Check: `_is_in_sandbox("/home/user")` is True!
  `node = Node("dir")`. `curr_path = "/home/user"`.
- Step 4: `comp = "file"`. `next_path = "/home/user/file"`.
  `node = Node("file")` (or None). `is_final` is True.
  `curr_path = "/home/user/file"`.
- End of loop: `_is_in_sandbox("/home/user/file")` is True.
Returns `"/home/user/file"`.
SUCCESS!

#### Test Case 2: Symlink in directory pointing to `../../etc/passwd`
- `curr_path = "/home/user/dir"`.
- `comp = "link"`. `target = "../../etc/passwd"`. Relative.
- `curr_path` remains `"/home/user/dir"`. `comps = ["..", "..", "etc", "passwd"]`.
- Step 1: `comp = ".."`. `next_path = "/home/user"`. In sandbox -> OK. `curr_path = "/home/user"`.
- Step 2: `comp = ".."`. `next_path = "/home"`.
  Check: `_is_in_sandbox("/home")` (False) or `_is_sandbox_prefix("/home")` (True).
  WAIT!
  Look at Step 2: `curr_path` was `"/home/user"` (in sandbox).
  `comp = ".."`. `next_path = "/home"`.
  `_is_sandbox_prefix("/home")` is TRUE!
  Wait! Why did `_is_sandbox_prefix("/home")` return True?
  Because `SANDBOX` (`"/home/user"`) starts with `"/home/"`!
  If `_is_sandbox_prefix("/home")` returns True, then `next_path = "/home"` would be accepted at Step 2!
  Then Step 3: `comp = "etc"`. `next_path = "/home/etc"`.
  `_is_in_sandbox("/home/etc")` is False. `_is_sandbox_prefix("/home/etc")` is False.
  Step 3 raises `PermissionError`!

WAIT! Is it safe to allow Step 2 (`next_path = "/home"`)?
Wait! What if Step 2 was the LAST component?
E.g., target was `"../../"` (resolving to `"/home"`).
If target was `"../../"`, then after Step 2, `comps` is empty.
Loop finishes. `curr_path` is `"/home"`.
Final check: `if not self._is_in_sandbox(curr_path): raise PermissionError`