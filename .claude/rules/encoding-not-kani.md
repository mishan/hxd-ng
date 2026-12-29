---
paths:
  - "crates/hxd-session/src/encoding.rs"
cite_file: crates/hxd-session/src/encoding.rs
cite_symbol: TextEncoding
source: "a trial of Kani, 2026-12-20"
created: 2026-12-29
review_by: 2027-03-29
---

Kani doesn't suit this file. It proved two small functions on slices and
indexes; anything that builds a `Vec` or `String` never finished, even at one
byte. The exhaustive unit tests cover the rest.
