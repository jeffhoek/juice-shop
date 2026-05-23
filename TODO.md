# Security Findings — Ranked TODO

**Ranking formula:** Severity (1–5) × Confidence (0–1) ÷ Fix Effort (1–5). Higher = fix first.

**Legend:** ✅ Fixed | 🔴 CRITICAL | 🟠 HIGH | 🟡 MEDIUM | 🔵 LOW | ❌ FALSE POSITIVE | 🎯 INTENTIONAL VULN (challenge, do not fix)

**Scanner coverage:** semgrep (42 findings), bandit (node_modules Python only), detect-secrets (json output), pip-audit (clean), pnpm-audit (51 vulns), ruff (2 Python syntax errors)

---

## 🔴 CRITICAL

### C-1 — `marsdb` command injection in NoSQL store ✅ Fixed (partial — input validation on likeProductReviews; full marsdb migration still pending)
**Score: 5 × 0.85 ÷ 5 = 0.85** | Source: pnpm-audit `GHSA-5mrr-rgp6-x4gr` | No fix available  
**Root cause:** `marsdb` is a direct runtime dependency (`package.json:143`) and is the NoSQL backend for product reviews (`data/mongodb.ts:reviewsCollection`) and orders (`data/mongodb.ts:ordersCollection`). The command injection CVE has no upstream fix.  
**Symptom vs root:** The CVE is on the collection query mechanism. All `reviewsCollection.find()`, `.insert()`, `.update()` calls are potential injection surfaces if query operators reach from user input.  
**Where it's used:** `routes/showProductReviews.ts`, `routes/createProductReviews.ts`, `routes/updateProductReviews.ts`, `routes/likeProductReviews.ts`, `routes/orderHistory.ts`  
**Blast radius:** Any authenticated user can POST to `/rest/products/:id/reviews` or read `/rest/products/:id/reviews`.  
**Fix path:** No upstream fix. Mitigation options (incremental):  
  1. Pin and patch `marsdb` locally (fork, apply minimal sanitization).  
  2. Migrate `reviewsCollection` and `ordersCollection` to a maintained in-memory store (e.g., `lowdb`, `nedb-promises`, or raw Map structures).  
  3. Validate all query inputs before they reach MarsDB calls.  
**Note:** Some product review challenges depend on MarsDB's NoSQL injection behavior (`noSqlChallenge`). Verify before touching query inputs.

### C-2 — `crypto-js < 4.2.0` (via direct dep `pdfkit ^0.11.0`)  
**Score: 5 × 0.80 ÷ 3 = 1.33** | Source: pnpm-audit `GHSA-xwcq-pm8m-c4vf` | Fix: `npm audit fix --force` (breaking)  
**Root cause:** `pdfkit` is a direct dep (`package.json:143`). Its bundled `crypto-js` implements PBKDF2 1,000× weaker than specified (uses 1 iteration instead of the algorithm's required count). Any PBKDF2 key derivation done through pdfkit is cryptographically broken.  
**Risk:** If pdfkit is used to generate PDFs containing cryptographic derivations (e.g., data export), key material is far weaker than intended.  
**Fix:** Upgrade `pdfkit` to `^0.18.0` which removes the `crypto-js` dependency. Check for API breakage in the data-export route.

### C-3 — `lodash ≤ 4.17.23` prototype pollution (via direct dep `sanitize-html`)  
**Score: 5 × 0.75 ÷ 3 = 1.25** | Source: pnpm-audit `GHSA-fvqr-27wr-82fm`, `GHSA-jf85-cpcp-j695`, `GHSA-4xc9-xhrj-v574` | Fix: `npm audit fix --force`  
**Root cause:** `sanitize-html` (direct dep, used in `lib/insecurity.ts:sanitizeHtml()`) depends on a prototype-pollutable `lodash`. An attacker who can craft specific sanitize-html inputs may pollute `Object.prototype`.  
**Symptom vs root:** All three semgrep HMAC/JWT hardcoding findings call `sanitizeHtml()`. If lodash pollution reaches sanitize-html's internal parsing, downstream object comparisons are affected.  
**Fix:** `npm install sanitize-html@latest` (currently `^2.17.4` fixes this). Verify the new version's API is compatible with the three call sites in `lib/insecurity.ts`.

---

## 🟠 HIGH

### H-1 — GitHub Actions shell injection in 3 CI workflows ✅ Fixed  
**Score: 4 × 0.90 ÷ 1 = 3.60** | Source: semgrep `yaml.github-actions.security.run-shell-injection.run-shell-injection`  
**Root cause:** `${{ github.ref_name }}` is interpolated directly into `run:` shell steps. A branch name containing `;`, `$(...)`, or backticks would execute arbitrary commands in the runner context.  
**Files:**  
- `.github/workflows/update-challenges-ebook.yml:25` — `wget .../juice-shop/${{ github.ref_name }}/data/static/challenges.yml`  
- `.github/workflows/update-challenges-www-legacy.yml:28,37` — two `run:` steps  
- `.github/workflows/update-challenges-www.yml:28,37` — two `run:` steps  
**Risk:** All three workflows use `workflow_dispatch` (manual trigger). If a maintainer runs the workflow on a branch with a crafted name, commands execute with the runner's permissions (including access to `secrets.BOT_TOKEN`). `github.sha` in commit messages is also interpolated but is always a hex string.  
**Mitigation note:** All three workflows have `if: github.repository == 'juice-shop/juice-shop'` — external PRs can't trigger them. But write-access actors can.  
**Fix:** Move each `github.ref_name` to an `env:` block and reference the env var inside `run:`:
```yaml
env:
  REF_NAME: ${{ github.ref_name }}
run: |
  if [ "$REF_NAME" = "master" ]; then ...
```

### H-2 — `express-jwt 0.1.3` — ancient direct dep with multiple CVEs  
**Score: 4 × 0.90 ÷ 4 = 0.90** | Source: pnpm-audit `GHSA-rvg8-pwq2-xj7q` (base64url OOB read), `GHSA-87vv-r9j6-g5qv` (moment ReDoS)  
**Root cause:** `package.json` pins `"express-jwt": "0.1.3"` — a 2013 release. The vulnerability chain is: `express-jwt 0.1.3` → `jsonwebtoken ≤ 8.5.1` → `jws ≤ 3.2.2` → `base64url < 3.0.0`. This predates algorithm pinning, meaning `alg: none` attacks and key confusion attacks are possible depending on the JWT verification call sites.  
**Usage:** `lib/insecurity.ts:isAuthorized()` calls `expressJwt({ secret: publicKey })`. The RS256 public key is passed as the secret, so an HS256-signed token with the public key as the HMAC secret could validate.  
**Symptom vs root:** The `hardcoded-jwt-secret` semgrep finding (`lib/insecurity.ts:56,152`) is an *intentional* challenge (`jwtTiers` challenges). But the algorithm confusion attack from the old `express-jwt` is *not* intentional — it's a real bypass of the auth middleware.  
**Fix path:** Cannot simply `npm install express-jwt@latest` — the API changed dramatically in v5+. Migration requires updating the call from `expressJwt({ secret: publicKey })` to the new `{ secret, algorithms: ['RS256'] }` signature. This is a 2-3 file change (insecurity.ts + server.ts guards). Plan this as a dedicated PR.

### H-3 — `socket.io-parser 4.0.0–4.2.5` — insufficient packet validation + binary attachments ✅ Fixed  
**Score: 4 × 0.85 ÷ 3 = 1.13** | Source: pnpm-audit `GHSA-cqmj-92xf-r6r9`, `GHSA-677m-j7p3-52f9`  
**Root cause:** `socket.io` (direct dep, used in `lib/startup/registerWebsocketEvents.ts`) pulls in `socket.io-parser 4.x`. A malformed packet can crash the parser or allow unbounded memory via binary attachments.  
**Blast radius:** Any WebSocket client can send crafted packets. The WebSocket is exposed on the same port as the HTTP server.  
**Fix:** `npm install socket.io@4.8.3` (latest). The pnpm-audit `--force` fix says this is a breaking change but the Socket.IO API used here (`io.on('connection', ...)`, `socket.emit()`, `socket.on()`) is stable across 4.x.

### H-4 — `ws 7.0.0–7.5.9 / 8.0.0–8.20.0` — DoS via HTTP headers (via `ethers` + `engine.io`)  
**Score: 4 × 0.80 ÷ 3 = 1.07** | Source: pnpm-audit `GHSA-3h5v-q93c-6h6q`, `GHSA-58qx-3vcg-4xpx`  
**Root cause:** `ethers ^6.16.0` (direct dep for Web3 challenges) and `engine.io` (Socket.IO dependency) both pull in vulnerable `ws`. Processing a WebSocket upgrade request with an unbounded number of HTTP headers can exhaust memory.  
**Fix:** `npm install ws@latest` transitively via upgrading `socket.io` (see H-3) and `ethers@latest`. Both need checking for API compat with the Web3 routes.

### H-5 — `got ≤ 11.8.3` — UNIX socket redirect (via direct dep `download ^8.0.0`)  
**Score: 4 × 0.75 ÷ 3 = 1.00** | Source: pnpm-audit `GHSA-pfrx-2q88-qq97`  
**Root cause:** `download` is a direct runtime dep (`package.json:107`). It's called from `lib/utils.ts:downloadToFile()` which is invoked by `lib/startup/customizeApplication.ts:78` and `lib/startup/customizeEasterEgg.ts:17` to fetch application assets at startup. The `got` version in `download`'s chain follows HTTP redirects into UNIX sockets, potentially reaching local services.  
**Conditions:** Only exploitable if the URL passed to `downloadToFile()` is attacker-controlled (i.e., via a malicious config file or SSRF into the config). In the default config, URLs are hardcoded in YAML config files.  
**Fix:** `npm install download@latest` (the audit says this will install `download@3.3.0` as a breaking change — that's a downgrade; investigate if `download@8.x` has an alternate `got` dep path). Alternatively, replace `download` with a patched `got` wrapper.

---

## 🟡 MEDIUM

### M-1 — `file-type 13.0.0–21.3.0` — infinite loop DoS on malformed ASF input  
**Score: 3 × 0.85 ÷ 2 = 1.27** | Source: pnpm-audit `GHSA-5v7r-6r5c-r473`  
**Root cause:** `file-type ^16.5.4` is a direct dep used in `routes/fileUpload.ts` (`checkFileType` function) to detect MIME type of uploaded files. A crafted file with a zero-size ASF sub-header causes an infinite loop, blocking the event loop.  
**Attack:** POST to `/file-upload` with a crafted binary file → Node.js event loop hangs → server unresponsive.  
**Fix:** `npm install file-type@22.0.1` (breaking — the import changed from CJS to ESM-only in v17). Adjust `routes/fileUpload.ts` import accordingly.

### M-2 — `http-cache-semantics < 4.1.1` — ReDoS (via `download → got → cacheable-request`)  
**Score: 3 × 0.75 ÷ 2 = 1.12** | Source: pnpm-audit `GHSA-rc47-6667-2j5j`  
**Root cause:** Transitive through `download` → `got` → `cacheable-request`. Triggered by a crafted `Cache-Control` header in a server's HTTP response during download. Blocked on fixing H-5 (`download` upgrade).

### M-3 — `currentUser.ts` — field filter allows reading non-password user fields  
**Score: 3 × 0.70 ÷ 2 = 1.05** | Source: semgrep `express.security.audit.remote-property-injection.remote-property-injection` | File: `routes/currentUser.ts:31`  
**Symptom:** Semgrep flags bracket notation `baseUser[field] = user?.data[field]` as remote property injection.  
**Root cause:** `GET /rest/user/whoami?fields=totpSecret` leaks the user's raw TOTP secret because `user.data.totpSecret` is defined (not undefined) and is included in the response. The named `passwordHashLeakChallenge` only covers the `password` field, but the mechanism exposes *any* defined field on the `UserModel`.  
**Distinction from intentional:** The `passwordHashLeakChallenge` (reading `?fields=password`) is **intentional**. Leaking `totpSecret`, `createdAt`, internal IDs via the same mechanism is **not intentional** and undermines 2FA challenges.  
**Fix:** Apply an explicit allowlist of returnable fields instead of the current deny-by-undefined approach:
```typescript
const ALLOWED_FIELDS = new Set(['id', 'email', 'lastLoginIp', 'profileImage', 'password'])
```
Mark `password` as allowed (to preserve the passwordHashLeakChallenge), exclude `totpSecret` and Sequelize internals.

### M-4 — `cookie < 0.7.0` — name/path/domain OOB characters (via `engine.io → socket.io`) ✅ Fixed  
**Score: 3 × 0.70 ÷ 3 = 0.70** | Source: pnpm-audit `GHSA-pxg6-pf52-xh8x`  
**Fix:** Resolved by the `socket.io` upgrade in H-3.

### M-5 — `uuid < 11.1.1` — buffer bounds check (via direct dep `sequelize`)  
**Score: 3 × 0.65 ÷ 3 = 0.65** | Source: pnpm-audit `GHSA-w5hq-g745-h8pq`  
**Root cause:** Sequelize uses `uuid` internally. Affected only when `buf` parameter is provided to `uuid.v3/v5/v6`, which Sequelize does not do in normal ORM use. Low practical risk.  
**Fix:** `npm install sequelize@latest` — verify model API compatibility.

### M-6 — `parseuri < 2.0.0` — ReDoS (via `socket.io-client → engine.io-client`) ✅ Partial (server-side engine.io fixed; test-only socket.io-client@3.1.3 still pulls old parseuri)  
**Score: 3 × 0.65 ÷ 2 = 0.97** | Source: pnpm-audit `GHSA-6fx8-h7jm-663j`  
**Fix:** Resolved by the `socket.io` upgrade in H-3 (the client package is also bumped).

---

## 🔵 LOW

### L-1 — `diff 5.0.0–5.2.1` — DoS via malformed patch (dev dep via `mocha`)  
**Score: 2 × 0.90 ÷ 1 = 1.80** | Source: pnpm-audit `GHSA-73rr-hh4g-fpgx`  
**Root cause:** `mocha` is a dev dep pulling in vulnerable `diff`. No production impact — only affects test runs.  
**Fix:** `npm install mocha@11.7.6` (latest). The audit says this is a "breaking change" but Mocha's 11.x API is compatible with `mocha -r tsx --recursive test/server/**/*.ts`.

### L-2 — `minimatch ≤ 3.1.3` — ReDoS (dev dep via `mocha`, runtime via `replace`)  
**Score: 2 × 0.80 ÷ 2 = 0.80** | Source: pnpm-audit, multiple CVEs  
**Root cause:** `replace` is a runtime dep (`data/datacreator.ts` uses it to patch challenge files at startup). The `minimatch` version in `replace`'s dep chain is vulnerable to catastrophic backtracking on crafted glob patterns. In `datacreator.ts`, glob patterns come from the code, not from user input.  
**Practical risk:** Very low — patterns are not user-controlled.  
**Fix:** Update `replace` or inline the replacement logic.

### L-3 — `nanoid ≤ 3.3.7` — predictable output + info disclosure (dev dep via `mocha`)  
**Score: 2 × 0.70 ÷ 1 = 1.40** | Source: pnpm-audit `GHSA-mwcw-c2x4-8c55`, `GHSA-qrpm-p2h7-hrv2`  
**Root cause:** Dev dep only (mocha). No production impact. Fix via mocha upgrade (L-1).

### L-4 — `serialize-javascript ≤ 7.0.4` — RCE via RegExp/Date deserialization (dev dep via `mocha`)  
**Score: 4 × 0.60 ÷ 1 = 2.40** | Source: pnpm-audit `GHSA-5c6j-r48x-rmvq`  
**Root cause:** `mocha` bundles `serialize-javascript`. If test output is piped into an `eval`-like context, RCE is possible. In normal `npm test` usage this doesn't apply.  
**Fix:** Mocha upgrade (L-1) pulls in a fixed version.

### L-5 — `lodash.set *` — prototype pollution (via `grunt-replace-json`, build-time only)  
**Score: 4 × 0.60 ÷ 1 = 2.40** | Source: pnpm-audit `GHSA-p6mc-m468-83gw` | No fix available  
**Root cause:** `grunt-replace-json` (build dep, used in `npm run package`) depends on `lodash.set` which has no fix. Build-time only, not in production bundle.  
**Mitigation:** Replace the `grunt-replace-json` usage in `Gruntfile.js` with a direct `lodash.set`-free alternative (e.g., `json-modify-cli` or inline JS in the Gruntfile).

### L-6 — `@tootallnate/once < 2.0.1` — control flow (via `sqlite3 → node-gyp`, build-time)  
**Score: 2 × 0.60 ÷ 2 = 0.60** | Source: pnpm-audit `GHSA-vpq2-c234-7xj6`  
**Root cause:** In `sqlite3`'s embedded `node-gyp` used only during native compilation. No runtime exposure.  
**Fix:** `npm install sqlite3@6.0.1` if build-time isolation matters.

### L-7 — `tar ≤ 7.5.10` — path traversal / arbitrary file write (via `sqlite3 → node-gyp`, build-time)  
**Score: 4 × 0.65 ÷ 1 = 2.60** | Source: pnpm-audit, multiple CVEs including `GHSA-34x7-hfp2-rc4v`  
**Root cause:** `sqlite3`'s embedded `node-gyp` uses a vulnerable `tar` for downloading pre-built binaries. Only triggered at `npm install` time, not at runtime. If a mitm attack intercepts the pre-built binary download, tar path traversal could write files outside the install directory.  
**Fix:** `npm install sqlite3@6.0.1` which uses a patched `node-gyp`.

### L-8 — `qs 6.11.1–6.15.1` — DoS crash in stringify (dev dep via `cypress`)  
**Score: 2 × 0.70 ÷ 1 = 1.40** | Source: pnpm-audit `GHSA-q8mj-m7cp-5q26`  
**Root cause:** Cypress dev dep. No production impact.

### L-9 — `js-yaml 4.0.0–4.1.0` — prototype pollution (dev dep via `mocha`)  
**Score: 3 × 0.70 ÷ 1 = 2.10** | Source: pnpm-audit `GHSA-mh29-5h37-fv8m`  
**Root cause:** Dev dep via mocha. Not the same `js-yaml` used in `server.ts` (which is the main runtime dep). Fix via mocha upgrade.

### L-10 — `notevil *` — sandbox escape (direct dep, intentional RCE challenge surface)  
**Score: 3 × 0.50 ÷ 1 = 1.50** | Source: pnpm-audit `GHSA-8g4m-cjm2-96wq`, semgrep `express-detect-notevil-usage`  
**Root cause:** `notevil` is a direct dep (`package.json:140`) used in `routes/b2bOrder.ts:23` as the sandbox for the `rceChallenge` and `rceOccupyChallenge`. The challenge *intentionally* allows sandbox escape. No fix available upstream.  
**Distinction:** The use of `notevil` IS intentional. The finding is accurate but the vulnerability is the challenge itself. Do not fix. Track only if `notevil` is used anywhere other than `b2bOrder.ts`.

### L-11 — `lib/codingChallenges.ts:76,78` — non-literal RegExp  
**Score: 2 × 0.30 ÷ 1 = 0.60** | Source: semgrep `detect-non-literal-regexp`  
**Root cause:** `new RegExp(\`vuln-code-snippet vuln-line.*${challengeKey}\`)` where `challengeKey` comes from reading snippet files off the local filesystem (`data/static/codefixes/*.info.yml`). Not user-controlled. ReDoS is only possible if an attacker can write to the filesystem.  
**Verdict:** Very low practical risk. No action needed unless filesystem write challenges are added.

---

## ❌ FALSE POSITIVES

These findings are confirmed false positives — either wrong context, node_modules noise, or test fixtures.

| ID | Source | File | Why FP |
|----|--------|------|--------|
| FP-1 | bandit (all 1000+ findings) | `frontend/node_modules/node-gyp/gyp/**/*.py` | Python build tooling inside node_modules. Zero relevance to application code. |
| FP-2 | ruff | `test/files/decrypt.py`, `test/files/decrypt_bruteforce.py` | Python 2 test fixture files for the encryption challenge. `print` without parens is intentional Python 2 syntax. No security issue. |
| FP-3 | semgrep `detected-jwt-token` | `frontend/src/app/app.guard.spec.ts:46`, `last-login-ip.component.spec.ts:72,78` | Hardcoded JWTs in unit test fixtures (`localStorage.setItem('token', ...)`). Well-known public test tokens (jwt.io example). Not real secrets. |
| FP-4 | detect-secrets | `.well-known/csaf/provider-metadata.json:14,18,22` | Hex strings are CSAF metadata fingerprints (SHA-256 hashes of public documents). Not secrets. |
| FP-5 | detect-secrets | `data/static/codefixes/nftMintChallenge_*.sol`, `data/static/web3-snippets/HoneyPotNFT.sol` | Base64 is Solidity smart contract bytecode / challenge content. Part of NFT challenges. |
| FP-6 | semgrep `detect-replaceall-sanitization` | `data/static/codefixes/restfulXssChallenge_2.ts:46` | This IS an intentionally weak HTML sanitization — it's a *wrong* code fix option for the coding challenge. The scanner is correct about the weakness; fixing it would break the challenge design. |
| FP-7 | semgrep `prototype-pollution-loop` | `frontend/src/hacking-instructor/helpers/helpers.ts:49` | `property` in the loop comes from `options.replacement[1].split('.')` where `options` is set by hacking-instructor scripts shipped in the codebase, not from user input. Effectively a static configuration lookup. |
| FP-8 | semgrep `detect-non-literal-regexp` | `lib/codingChallenges.ts:76,78` | `challengeKey` is read from the local filesystem (YAML files), not from HTTP requests. See L-11. |
| FP-9 | detect-secrets | `.github/workflows/ci.yml:374` | Base64 high entropy string in CI config is likely a encoded test value or encoded credential reference (not a plaintext secret — the hashed_secret field shows it was detected by entropy, not by key pattern). Verify: if it's a `${{ secrets.* }}` reference or a public key fingerprint, it's a FP. |
| FP-10 | semgrep `unsafe-formatstring` | `server.ts:157` | `console.error('Error in timed startup function: ' + name, err)` — `name` is a hardcoded string argument (`'validatePreconditions'`, etc.), not user input. Not format-string injectable. |

---

## 🎯 INTENTIONAL VULNERABILITIES (challenge implementations — do not fix)

These semgrep/audit findings hit real vulnerability patterns that are **load-bearing challenge implementations**. Fixing them breaks the app's purpose. They are confirmed intentional by `// vuln-code-snippet vuln-line` annotations in source.

| ID | File | Line | Challenge(s) | Finding |
|----|------|------|--------------|---------|
| IV-1 | `routes/login.ts` | 34 | `loginAdminChallenge`, `loginBenderChallenge`, `loginJimChallenge` | SQL injection via raw template literal in Sequelize query |
| IV-2 | `routes/search.ts` | 23 | `unionSqlInjectionChallenge`, `dbSchemaChallenge` | SQL injection in product search |
| IV-3 | `data/static/codefixes/dbSchemaChallenge_1.ts`, `_3.ts` | 5, 11 | Coding challenge wrong answers | Intentionally vulnerable code fix options |
| IV-4 | `data/static/codefixes/unionSqlInjectionChallenge_1.ts`, `_3.ts` | 6, 10 | Coding challenge wrong answers | Intentionally vulnerable code fix options |
| IV-5 | `routes/userProfile.ts` | 61 | `usernameXssChallenge` (SSTI) | `eval(code)` on username containing `#{...}` |
| IV-6 | `routes/captcha.ts` | 22 | `captchaBypassChallenge` | `eval(expression)` for math evaluation |
| IV-7 | `routes/b2bOrder.ts` | 23 | `rceChallenge`, `rceOccupyChallenge` | `notevil` safeEval with user-controlled `orderLinesData` |
| IV-8 | `routes/fileUpload.ts` | 83 | `xxeFileDisclosureChallenge`, `xxeDosChallenge` | `libxml.parseXml` with `noent: true` |
| IV-9 | `routes/redirect.ts` | 19 | `redirectChallenge` | Open redirect via `url.includes(allowedUrl)` (bypassable) |
| IV-10 | `server.ts` | 269, 273, 277, 281 | `directoryListingChallenge`, `accessLogDisclosureChallenge` | `serveIndex` exposes `/ftp`, `/encryptionkeys`, `/support/logs` |
| IV-11 | `lib/insecurity.ts` | 28 (private key), 44 (HMAC) | Multiple JWT/HMAC challenges | Hardcoded RSA private key + hardcoded HMAC secret |
| IV-12 | `routes/videoHandler.ts` | 57, 71 | `videoXssChallenge` | XSS payload injected into `<script>` tag via subtitle file |
| IV-13 | `views/promotionVideo.pug` | 75 | `videoXssChallenge` | Pug `!=` explicit unescape |
| IV-14 | `data/static/users.yml` | 3–277 | Various user-specific challenges | Seed user passwords and `totpSecret` in plaintext (intentional for challenge data) |
| IV-15 | `routes/fileServer.ts` | 33 | `nullByteChallenge`, `easterEggLevelOneChallenge`, `forgottenBackupChallenge` | `res.sendFile(path.resolve('ftp/', file))` — protected by allowlist + `cutOffPoisonNullByte` but intentionally bypassable via null byte |
| IV-16 | `routes/currentUser.ts` | 30–31 | `passwordHashLeakChallenge` | `?fields=password` leaks MD5 hash via bracket notation (only password field is intentional — see M-3 for non-intentional side effect) |

---

## Fix Order Summary

| Priority | ID | Action | Effort |
|---|---|---|---|
| 1 | H-1 | Fix GH Actions shell injection (3 files, 1-line env var each) | 30 min |
| 2 | H-3 + H-4 + M-4 + M-6 | Upgrade `socket.io@4.8.3` (fixes parser, ws, cookie, parseuri) | 2 hr |
| 3 | L-1 + L-2†partial + L-3 + L-4 + L-9 | Upgrade `mocha@11.7.6` (fixes diff, nanoid, serialize-js, js-yaml) | 1 hr |
| 4 | C-3 | Upgrade `sanitize-html@latest` (fixes lodash prototype pollution) | 2 hr |
| 5 | C-2 | Upgrade `pdfkit@^0.18.0` (fixes crypto-js) | 1 hr |
| 6 | M-3 | Add field allowlist in `currentUser.ts` | 1 hr |
| 7 | M-1 | Upgrade `file-type@22.0.1` (ESM migration needed) | 3 hr |
| 8 | H-2 | Migrate `express-jwt` to `^8.x` with algorithm pinning | 4 hr |
| 9 | H-5 + M-2 | Resolve `download`/`got` (evaluate `download` replacement) | 2 hr |
| 10 | L-7 | Upgrade `sqlite3@6.0.1` (tar path traversal, build-time) | 1 hr |
| 11 | C-1 | Assess marsdb migration path (large, plan required) | Multiple sprints |

†`replace` minimatch (L-2) is partially blocked by `marsdb` migration if `datacreator.ts` usage changes.
