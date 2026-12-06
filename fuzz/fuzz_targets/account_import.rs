//! The account import (`docs/proposals/account-store.md` §11): a roles
//! file, a successors file and account files, apart by NUL, imported and
//! every read held to the old backend's answers, or refused naming where.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let dir = tempfile::tempdir().unwrap();
    hxd_auth_file::import::differential::fuzz_one(dir.path(), data);
});
