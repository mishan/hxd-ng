use proptest::prelude::*;

use crate::outbox::conformance;

use super::{
    memory_dumped, recreated, run, run_ablated, run_failing_each_call, run_scenarios, step,
    Ablated, First, ABLATIONS, FOLLOW, REACT,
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
#[should_panic(expected = "key is not its account's")]
fn check_3_catches_a_link_that_ends_none_of_its_sessions() {
    ablated(Ablated::LinkEndsNone);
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

#[test]
#[should_panic(expected = "moved onto a key alice had stopped linking")]
fn check_14_catches_a_links_claim_made_after_its_commit() {
    ablated(Ablated::LinkClaimsAfter);
}

#[test]
#[should_panic(expected = "not where the commits put it")]
fn check_6_catches_a_write_under_the_mailbox_its_session_had() {
    ablated(Ablated::WriteUnresolved);
}

#[test]
#[should_panic(expected = "follows is not where the commits put it")]
fn check_6_catches_a_follow_under_the_mailbox_its_session_had() {
    let steps = [step(FOLLOW, 1, 2)];
    run_ablated(&memory_dumped, &steps, Ablated::WriteUnresolved);
}

#[test]
#[should_panic(expected = "reacted to is not where the commits put it")]
fn check_6_catches_a_reaction_under_the_mailbox_its_session_had() {
    let steps = [step(REACT, 1, 2)];
    run_ablated(&memory_dumped, &steps, Ablated::WriteUnresolved);
}

#[test]
#[should_panic(expected = "shows an avatar its account did not set")]
fn check_6_catches_an_avatar_stored_and_not_shown() {
    ablated(Ablated::AvatarUnshown);
}

#[test]
fn an_account_made_again_before_its_purges_answers_as_another() {
    for (linked, first) in [false, true]
        .into_iter()
        .flat_map(|linked| [(linked, First::Reads), (linked, First::Writes)])
    {
        recreated(&memory_dumped, &conformance::memory, linked, first);
    }
}

#[test]
#[should_panic(expected = "answered by what was there before")]
fn an_account_made_again_catches_a_read_ahead_of_a_purge() {
    recreated(
        &memory_dumped,
        &conformance::memory,
        false,
        First::ReadsAhead,
    );
}

proptest! {
    // Held after every drawn step, with nothing failing:
    // - check 2, the view is what a fresh load builds;
    // - check 3, every session carries the view's account for its login,
    //   none is left for a login the view lacks, and each acts under the
    //   key its account links;
    // - check 4, every session was last told the view's account;
    // - check 1 on every step answered with an error (a wrong password, a
    //   busy login, a refused act): nothing changed, nothing told;
    // - check 13, every purge names the account its commit found;
    // - check 14, stored mail is a key's only if its account linked the key
    //   since it was sent or last seen under the bare login, and never left behind by one that links it;
    // - check 6: every session shows its account's avatar, and at every
    //   tick and at the end each device, avatar and follow a session stored is
    //   where the commits since put it;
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
