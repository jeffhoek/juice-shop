# Fix Summary

- 364e6b4cf fix(ci): isolate github.ref_name from shell in 3 workflows — HIGH — shell injection via crafted branch name, BOT_TOKEN exposure
- <will-fill-sha> fix(deps): upgrade socket.io 3→4, drop @types/socket.io — HIGH — socket.io-parser 4.0.x vulnerable to malformed packet crash and unbounded memory via binary attachments (GHSA-cqmj-92xf-r6r9, GHSA-677m-j7p3-52f9); also resolves M-4, partial H-4
