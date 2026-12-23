use proptest::prelude::*;

use super::{
    memory_dumped, run, run_ablated, run_failing_each_call, run_scenarios, step, Ablated,
    ABLATIONS, CLAIM_RACING, LINK, SEND, UNLINK,
};

#[test]
fn the_memory_store_keeps_every_fixed_scenario() {
    run_scenarios(&memory_dumped);
}

/// The ablation `ablated` stands for, run on its scenario.
fn ablated(ablated: Ablated) {
    let (_, steps) = ABLATIONS.iter().find(|(a, _)| *a == ablated).unwrap();
    run_ablated(&memory_dumped, steps, ablated);
}

#[test]
#[should_panic(expected = "an error left a change")]
fn check_1_catches_an_error_that_wrote() {
    ablated(Ablated::ErrorWrites);
}

#[test]
#[should_panic(expected = "an error told something")]
fn check_1_catches_an_error_that_told() {
    ablated(Ablated::ErrorTells);
}

#[test]
#[should_panic(expected = "the view is not the store")]
fn check_2_catches_a_view_behind_its_store() {
    ablated(Ablated::ViewBehind);
}

#[test]
#[should_panic(expected = "account is not the view's")]
fn check_3_catches_a_session_not_given_its_account() {
    ablated(Ablated::NotGiven);
}

#[test]
#[should_panic(expected = "was told an account that is not the view's")]
fn check_4_catches_a_change_not_told() {
    ablated(Ablated::Untold);
}

#[test]
#[should_panic(expected = "a job pending after clean ticks")]
fn check_17_catches_a_writer_that_never_runs() {
    ablated(Ablated::WriterStopped);
}

#[test]
#[should_panic(expected = "a job its commit does not fit")]
fn check_13_catches_a_delete_planned_before_a_link() {
    ablated(Ablated::UncheckedPlan);
}

#[test]
#[should_panic(expected = "moved onto a key alice had stopped linking")]
fn check_14_catches_a_claim_committed_outside_its_hold() {
    ablated(Ablated::ClaimOutsideHold);
}

/// A message a session under no key sent while its account linked one, left
/// under the bare login by an unlink, is no more the key's than one sent
/// after it.
#[test]
#[should_panic(expected = "moved onto a key alice had stopped linking")]
fn check_14_catches_a_claim_of_what_an_unlink_left() {
    let steps = [
        step(LINK, 1, 0),
        step(SEND, 1, 1),
        step(UNLINK, 1, 0),
        step(CLAIM_RACING, 1, 0),
    ];
    run_ablated(&memory_dumped, &steps, Ablated::ClaimOutsideHold);
}

#[test]
#[should_panic(expected = "moved onto a key alice had stopped linking")]
fn check_14_catches_a_links_claim_made_after_its_commit() {
    ablated(Ablated::LinkClaimsAfter);
}

proptest! {
    // Held after every drawn step, with nothing failing:
    // - check 2, the view is what a fresh load builds;
    // - check 3, every session carries the view's account for its login,
    //   none is left for a login the view lacks, and one may act for its
    //   account exactly while the account links the key it acts under;
    // - check 4, every session was last told the view's account;
    // - check 1 on every step answered with an error (a wrong password, a
    //   busy login, a refused act): nothing changed, nothing told;
    // - check 13, every purge names the account its commit found;
    // - check 14, stored mail is a key's only if its account linked the key
    //   since it was sent or last seen under the bare login, and never left behind by one that links it;
    // - check 17 at every tick and at the end: no job pending, no owed
    //   work, and a second round of ticks changes and tells nothing.
    // Loosened: none.
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn the_memory_store_keeps_every_drawn_step_whole(
        steps in proptest::collection::vec(any::<u32>(), 1..30)
    ) {
        run(&memory_dumped, &steps).each_step_ran("drawn");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    #[test]
    fn the_memory_store_is_left_as_it_was_by_a_drawn_step_that_fails(
        steps in proptest::collection::vec(any::<u32>(), 1..6)
    ) {
        run_failing_each_call(&memory_dumped, &steps).each_step_ran("drawn");
    }
}
