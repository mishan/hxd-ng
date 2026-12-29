---
paths:
  - "crates/hxd-registrar/src/lib.rs"
cite_file: crates/hxd-registrar/src/lib.rs
cite_symbol: accept_rotation
source: "dropped from the registrar's rotation work, 2026-11-18"
created: 2026-12-29
review_by: 2027-03-29
---

The old key's revocation takes a rotation that waits, on purpose. Refusing it
looks like an easy protection, but six rounds of review each found a way round.
Don't try it again without a written model and property tests first.
