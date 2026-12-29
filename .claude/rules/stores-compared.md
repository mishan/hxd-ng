---
paths:
  - "crates/hxd-core/src/**/memory.rs"
  - "crates/hxd-core/src/**/conformance.rs"
  - "crates/hxd-registrar/src/{memory,conformance}.rs"
  - "crates/hxd-store-sqlite/src/**"
cite_file: crates/hxd-core/src/account_store/conformance.rs
cite_symbol: AccountStore
source: "PR #516"
created: 2026-12-29
review_by: 2027-03-29
---

A trait with a memory store and a SQLite store gets, from its first commit, a
property test that runs the same random operations on both and compares the
answers. Fixed conformance cases are not enough: every CodeRabbit finding on
#516 was the two stores drifting apart.
