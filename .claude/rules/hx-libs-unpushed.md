---
paths:
  - "Cargo.toml"
cite_file: Cargo.toml
cite_symbol: hx-libs.git
source: "the news work's hx-libs changes, 2026-09-23"
created: 2026-12-29
review_by: 2027-03-29
---

To work against an hx-libs commit that isn't pushed, save `Cargo.lock`, then put
a `[patch."https://github.com/mishan/hx-libs.git"]` with local paths in an
untracked `.cargo/config.toml`. Cargo rewrites the lock while it is there.

Before committing, delete the patch, restore the lock, and change the revision
in both `Cargo.toml` and `Cargo.lock`. Push hx-libs first, then build once
without the patch.
