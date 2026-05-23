# Fix Summary

---

## 364e6b4cf — fix(ci): isolate ref_name from shell in 3 workflows

**Severity:** HIGH | **TODO:** H-1

**Problem:** `${{ github.ref_name }}` was interpolated directly into `run:` shell steps in three CI workflows. A branch name containing `;`, `$(...)`, or backtick sequences would execute arbitrary commands in the runner context before the shell sees the string. Five injection points: `update-challenges-ebook.yml:25`, `update-challenges-www-legacy.yml:28,37`, `update-challenges-www.yml:28,37`.

**Root cause:** GitHub's expression evaluator expands `${{ }}` contexts before the shell interpreter parses the command string. No escaping is applied, so shell metacharacters in `github.ref_name` execute verbatim.

**Fix:** Moved each `github.ref_name` reference in `run:` blocks to a step-level `env:` variable (`REF_NAME`). Values bound via `env:` are passed out-of-band and are never subject to shell word-splitting or metacharacter expansion. `with:` fields (`branch:`, `commit_message:`) that also interpolate `ref_name` are not `run:` shells and were left unchanged.

**Blast radius:** All three workflows use `workflow_dispatch` and are gated by `if: github.repository == 'juice-shop/juice-shop'`, so external forks cannot trigger them. Risk is limited to write-access collaborators triggering a dispatch on a maliciously named branch — but that actor has access to `secrets.BOT_TOKEN`.

**Tests:** CI config change — failing-test-first step skipped per EXAM_NOTES policy.

---

## 547ae24c2 — fix(deps): upgrade socket.io 3→4, drop @types/socket.io

**Severity:** HIGH | **TODO:** H-3 (also resolves M-4, engine.io side of H-4)

**Problem:** `socket.io@3.1.2` pulled in `socket.io-parser@4.0.5`. A crafted WebSocket packet — either with an out-of-range type field or an unbounded binary attachment count — crashes the server-side parser or exhausts heap memory. Any unauthenticated client on the WebSocket port can trigger this; no login required.

**Root cause:** `socket.io-parser` 4.0.0–4.2.5 lacks bounds checking on the packet type byte (`GHSA-cqmj-92xf-r6r9`) and does not cap the `attachments` count in binary packets (`GHSA-677m-j7p3-52f9`). The fix is in `4.2.6`, which ships only with `socket.io` v4 — v3 pins `socket.io-parser ~4.0.3`.

**Fix:** Bumped `socket.io` from `^3.1.2` to `^4.8.3`. In pnpm's isolated dependency store, `socket.io@4.8.3` resolves `socket.io-parser@4.2.6` (the patched version). Removed `@types/socket.io@2.1.13`: these are v2-era type stubs that conflict with v4's bundled TypeScript types — `tsc --noEmit` passes clean after removal. Runtime API surface (`new Server()`, `io.on()`, `socket.emit()`, `socket.on()`) is stable across v3→v4; no source changes required. The v3 test client (`socket.io-client@3.1.3`) remains compatible with a v4 server per the socket.io migration guide.

**Side effects fixed:** M-4 (`cookie < 0.7.0` OOB characters via `engine.io@6.6.x` now pulled in by socket.io v4). H-4's engine.io vector (`ws` DoS via `engine.io`) is resolved server-side; the `ethers` vector in H-4 is not addressed here.

**Blast radius:** WebSocket is exposed on the same port as HTTP with no auth required to open a connection.

**Tests:** Pre-existing native-binding failures (sqlite3, libxmljs2 — blocked build scripts under pnpm) prevent running the full suite. `tsc --noEmit` passes. `socket.test.ts` exercises connect/emit/on and is the regression guard; API is unchanged.
