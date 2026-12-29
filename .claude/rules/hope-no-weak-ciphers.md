---
paths:
  - "crates/hxd-session/src/hope.rs"
  - "docs/hope.md"
cite_file: crates/hxd-session/src/hope.rs
cite_symbol: Handshake
source: "maintainer's decision, 2026-11-03"
created: 2026-12-29
review_by: 2027-03-29
---

Don't add RC4 or another breakable cipher so that an old client can connect
encrypted, and never show a session under one as encrypted. Plain text makes no
promise; a broken cipher makes a false one. Such a client logs in over plain
text, or its author adds a strong cipher.
