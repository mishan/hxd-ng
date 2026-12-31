//! The reaction desk: the one place reaction state changes.
//!
//! Every write to the log's reactions and every change to [`Live`] is an
//! op queued here and applied in order by whichever caller finds no op
//! being applied, as public chat is committed (`chat::ChatCommit`): no
//! thread of its own. The caller that leads takes what is queued, applies
//! it, answers each op's caller, and hands the lead to the next caller
//! waiting, so one busy caller cannot keep it.
//!
//! A run's reactions go to the log in one transaction (`ChatLog::
//! react_all`, all or none); if that transaction fails or panics, each is
//! tried again alone, so one bad act fails itself and not its neighbors.
//! Every other op is its own step, in queue order.
//!
//! The order locks are taken in: a room's serial, or `friend_writes`,
//! then the desk (waiting on an op, or leading), then the roster, then a
//! store. Nothing waits on the desk while it holds the roster; an op
//! never takes a serial or `friend_writes` nor waits on the desk itself;
//! and ops are short, because a waiter may hold a room's serial or
//! `friend_writes`, so a long piece of work is many ops. What a caller
//! holding the roster must tell the desk is never waited on: a relayed
//! line goes to a buffer of each room's newest, at most its live window,
//! which the next run takes first, and a room archived is posted as an op
//! for the next leader, waking the flusher when there is none.
//!
//! A panic in an op, or in the log under one, answers that op's caller
//! as a panic and nobody else's: the run goes on, the lead is handed on.
//! An op whose caller may hold a room's serial answers a panic as an
//! error instead ([`Core::desk_caught`]), so the serial is not poisoned.

use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::SystemTime;

use super::{Live, Owe, ReactAct, Reacted, ReactionKey};
use crate::history::{ChatLog, LineId};
use crate::inbox::{Mailbox, StoreError};
use crate::Core;

/// The most ops one leader applies before it hands the lead on.
const RUN: usize = 256;

/// One reaction, owned, as it waits for the log.
pub(crate) struct Act {
    pub(crate) channel: u32,
    pub(crate) line: LineId,
    pub(crate) who: Mailbox,
    pub(crate) nick: String,
    pub(crate) key: ReactionKey,
    pub(crate) add: bool,
    pub(crate) at: SystemTime,
    pub(crate) max_keys: usize,
    pub(crate) max_per_user: usize,
}

impl Act {
    fn borrowed(&self) -> ReactAct<'_> {
        ReactAct {
            channel: self.channel,
            line: self.line,
            who: &self.who,
            nick: &self.nick,
            key: &self.key,
            add: self.add,
            at: self.at,
            max_keys: self.max_keys,
            max_per_user: self.max_per_user,
        }
    }
}

type Work = Box<dyn FnOnce(&Core, &mut Live) -> Box<dyn Any + Send> + Send>;

enum Op {
    React(Act),
    Work(Work),
}

enum Slot {
    Waiting,
    /// This op's caller leads the next run.
    Lead,
    Done(Box<dyn Any + Send>),
}

struct Ticket {
    op: Mutex<Option<Op>>,
    /// Someone waits on its answer; a posted op is answered to nobody
    /// and never leads.
    waited: bool,
    slot: Mutex<Slot>,
    ready: Condvar,
}

impl Ticket {
    fn set(&self, slot: Slot) {
        *self.slot.lock().unwrap() = slot;
        self.ready.notify_one();
    }
}

#[derive(Default)]
struct State {
    queue: VecDeque<Arc<Ticket>>,
    leading: bool,
}

pub(crate) struct Desk {
    state: Arc<Mutex<State>>,
    /// The flusher's, shared with [`Live`]: also woken by an op posted
    /// to a desk nobody leads, which the flusher's next run applies.
    pub(super) wake: Arc<tokio::sync::Notify>,
    /// Held by the leader alone while it applies a run.
    pub(super) live: Mutex<Live>,
    /// Lines relayed since the last run, each room's newest, at most its
    /// live window: what the next run takes first.
    relayed: Mutex<HashMap<u32, VecDeque<LineId>>>,
    /// The rest of the op being applied, set by it to go before every op
    /// behind it ([`Core::desk_continue`]).
    rest: Mutex<Option<Work>>,
}

impl Default for Desk {
    fn default() -> Self {
        let wake = Arc::new(tokio::sync::Notify::new());
        Desk {
            state: Arc::default(),
            live: Mutex::new(Live {
                wake: wake.clone(),
                ..Live::default()
            }),
            wake,
            relayed: Mutex::default(),
            rest: Mutex::default(),
        }
    }
}

/// Where an op is posted from without the core in hand: the history
/// store's job queue, which an install hands its jobs.
#[derive(Clone)]
pub(crate) struct Poster {
    state: Arc<Mutex<State>>,
    wake: Arc<tokio::sync::Notify>,
}

impl Poster {
    /// Queue `f` for the desk's next leader and go on.
    pub(crate) fn post(&self, f: impl FnOnce(&Core, &mut Live) + Send + 'static) {
        let work: Work = Box::new(move |c, l| {
            f(c, l);
            Box::new(())
        });
        let ticket = Arc::new(Ticket {
            op: Mutex::new(Some(Op::Work(work))),
            waited: false,
            slot: Mutex::new(Slot::Waiting),
            ready: Condvar::new(),
        });
        let mut st = self.state.lock().unwrap();
        st.queue.push_back(ticket);
        // Otherwise it would wait for whoever next waits on the desk.
        if !st.leading {
            self.wake.notify_one();
        }
    }
}

/// An op that panicked, answered to its caller as that.
struct Panicked;

fn panicked() -> Box<dyn Any + Send> {
    Box::new(Panicked)
}

fn boxed(r: Result<Reacted, StoreError>) -> Box<dyn Any + Send> {
    Box::new(r)
}

impl Desk {
    pub(crate) fn poster(&self) -> Poster {
        Poster {
            state: self.state.clone(),
            wake: self.wake.clone(),
        }
    }

    pub(super) fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// How many callers wait at the desk, for a test to know its racer
    /// has arrived.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.queue.iter().filter(|t| t.waited).count()
    }

    /// `id` was relayed in `room`, told from under the roster: kept for
    /// the next run, no more of a room's than its window holds.
    pub(crate) fn relayed(&self, room: u32, id: LineId, window: usize) {
        let mut relayed = self.relayed.lock().unwrap_or_else(|e| e.into_inner());
        let ring = relayed.entry(room).or_default();
        ring.push_back(id);
        while ring.len() > window {
            ring.pop_front();
        }
    }

    /// The tickets queued and the lines relayed and not yet taken.
    #[cfg(test)]
    pub(crate) fn backlog(&self) -> (usize, usize) {
        let queued = self.state.lock().unwrap().queue.len();
        let relayed = self.relayed.lock().unwrap();
        (queued, relayed.values().map(VecDeque::len).sum())
    }
}

impl Core {
    /// Apply `f` at the desk, in order with every other op, and answer
    /// what it does. Never called holding the roster's lock.
    #[track_caller]
    pub(crate) fn desk<R: Send + 'static>(
        &self,
        f: impl FnOnce(&Core, &mut Live) -> R + Send + 'static,
    ) -> R {
        let work: Work = Box::new(move |c, l| Box::new(f(c, l)));
        match self.desk_submit(Op::Work(work)).downcast::<R>() {
            Ok(r) => *r,
            Err(_) => panic!("a reaction desk op panicked"),
        }
    }

    /// [`Core::desk`] for a caller that may hold a room's serial: a panic
    /// in `f` is answered `None` rather than raised.
    #[track_caller]
    pub(crate) fn desk_caught<R: Send + 'static>(
        &self,
        f: impl FnOnce(&Core, &mut Live) -> R + Send + 'static,
    ) -> Option<R> {
        let work: Work = Box::new(move |c, l| Box::new(f(c, l)));
        self.desk_submit(Op::Work(work))
            .downcast::<R>()
            .ok()
            .map(|r| *r)
    }

    /// Queue `f` for the desk's next leader and go on: for a caller that
    /// holds the roster, which may not wait on the desk.
    pub(crate) fn desk_post(&self, f: impl FnOnce(&Core, &mut Live) + Send + 'static) {
        self.desk.poster().post(f);
    }

    /// From inside an op: `f` applied next, before every op behind this
    /// one, as the rest of a piece of work cut into short ops.
    pub(crate) fn desk_continue(&self, f: impl FnOnce(&Core, &mut Live) + Send + 'static) {
        let work: Work = Box::new(move |c, l| {
            f(c, l);
            Box::new(())
        });
        *self.desk.rest.lock().unwrap_or_else(|e| e.into_inner()) = Some(work);
    }

    /// One reaction to the log, in a run's one transaction, and the line
    /// owed a summary where it changed: `act`'s, asked as it takes its
    /// place among the jobs that move or take a mailbox's. `None` where it
    /// answers none.
    #[track_caller]
    pub(crate) fn desk_react(
        &self,
        act: impl FnOnce() -> Option<Act>,
    ) -> Result<Option<Reacted>, StoreError> {
        let queued = self.under_live(|| act().map(|a| self.desk_queue(Op::React(a))))?;
        let Some((me, lead)) = queued else {
            return Ok(None);
        };
        self.reaction_queued();
        match self.desk_wait(me, lead).downcast::<Result<_, _>>() {
            Ok(r) => r.map(Some),
            Err(_) => panic!("a reaction desk op panicked"),
        }
    }

    #[track_caller]
    fn desk_submit(&self, op: Op) -> Box<dyn Any + Send> {
        let (me, lead) = self.desk_queue(op);
        self.desk_wait(me, lead)
    }

    /// `op` in its place, and whether its caller leads: to be waited on in
    /// either case ([`Self::desk_wait`]), nobody else leading until it is.
    fn desk_queue(&self, op: Op) -> (Arc<Ticket>, bool) {
        let me = Arc::new(Ticket {
            op: Mutex::new(Some(op)),
            waited: true,
            slot: Mutex::new(Slot::Waiting),
            ready: Condvar::new(),
        });
        let lead = {
            let mut st = self.desk.state.lock().unwrap();
            st.queue.push_back(me.clone());
            !std::mem::replace(&mut st.leading, true)
        };
        (me, lead)
    }

    #[track_caller]
    fn desk_wait(&self, me: Arc<Ticket>, lead: bool) -> Box<dyn Any + Send> {
        crate::instrument::waits("the desk", crate::instrument::DESK_WAITS);
        if lead {
            me.set(Slot::Lead);
        }
        let mut slot = me.slot.lock().unwrap();
        loop {
            match std::mem::replace(&mut *slot, Slot::Waiting) {
                Slot::Waiting => slot = me.ready.wait(slot).unwrap(),
                Slot::Done(answer) => return answer,
                Slot::Lead => {
                    drop(slot);
                    return self.desk_lead(&me);
                }
            }
        }
    }

    /// Apply runs until `me`'s op is answered and nobody else is waiting
    /// behind ops only posted, then hand the lead on: `me`'s answer.
    fn desk_lead(&self, me: &Arc<Ticket>) -> Box<dyn Any + Send> {
        let mut mine = None;
        loop {
            let run: Vec<Arc<Ticket>> = {
                let mut st = self.desk.state.lock().unwrap();
                let n = st.queue.len().min(RUN);
                st.queue.drain(..n).collect()
            };
            // Whatever an op or the log under it does, every caller in the
            // run is answered and the lead goes on.
            let answers =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.desk_apply(&run)))
                    .unwrap_or_else(|_| run.iter().map(|_| panicked()).collect());
            for (t, answer) in run.iter().zip(answers) {
                if Arc::ptr_eq(t, me) {
                    mine = Some(answer);
                } else if t.waited {
                    t.set(Slot::Done(answer));
                }
            }
            let mut st = self.desk.state.lock().unwrap();
            let next = st.queue.iter().find(|t| t.waited).cloned();
            match (next, &mine, st.queue.is_empty()) {
                // Another caller waits: it leads, posted ops before it
                // in its run.
                (Some(next), Some(_), _) => {
                    next.set(Slot::Lead);
                    break;
                }
                (None, Some(_), true) => {
                    st.leading = false;
                    break;
                }
                // Mine is not answered yet, or only posted ops are
                // left, which nobody else would apply.
                _ => {}
            }
        }
        mine.expect("the leader's op is in a run it applied")
    }

    /// Apply a run in order: its reactions together in one transaction
    /// where they come together, every other op as itself.
    fn desk_apply(&self, run: &[Arc<Ticket>]) -> Vec<Box<dyn Any + Send>> {
        let mut live = self.desk.live();
        let relayed =
            std::mem::take(&mut *self.desk.relayed.lock().unwrap_or_else(|e| e.into_inner()));
        for (room, ids) in relayed {
            for id in ids {
                live.relayed(room, id);
            }
        }
        let mut answers: Vec<Box<dyn Any + Send>> = Vec::with_capacity(run.len());
        let take = |t: &Ticket| t.op.lock().unwrap().take().expect("an op is applied once");
        let is_react = |t: &Ticket| matches!(*t.op.lock().unwrap(), Some(Op::React(_)));
        let mut i = 0;
        while i < run.len() {
            match take(&run[i]) {
                Op::React(first) => {
                    let mut acts = vec![first];
                    while run.get(i + 1).is_some_and(|t| is_react(t)) {
                        i += 1;
                        if let Op::React(a) = take(&run[i]) {
                            acts.push(a);
                        }
                    }
                    answers.extend(self.desk_react_all(&mut live, &acts));
                }
                Op::Work(work) => {
                    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        work(self, &mut live)
                    }));
                    answers.push(done.unwrap_or_else(|_| panicked()));
                }
            }
            i += 1;
            let rest = self
                .desk
                .rest
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(rest) = rest {
                // The run ends here: the rest, then what the run had not
                // reached, at the head of the queue, answered in a later run.
                let mut st = self.desk.state.lock().unwrap();
                for t in run[i..].iter().rev() {
                    st.queue.push_front(t.clone());
                }
                st.queue.push_front(Arc::new(Ticket {
                    op: Mutex::new(Some(Op::Work(rest))),
                    waited: false,
                    slot: Mutex::new(Slot::Waiting),
                    ready: Condvar::new(),
                }));
                break;
            }
        }
        answers
    }

    /// A run's reactions, answered each: together in one transaction, or
    /// where that fails or panics, each again alone, so one act's error or
    /// panic is its own.
    fn desk_react_all(&self, live: &mut Live, acts: &[Act]) -> Vec<Box<dyn Any + Send>> {
        let Some(log) = self.history.as_ref() else {
            return (acts.iter())
                .map(|_| boxed(Err(StoreError::new("no chat log"))))
                .collect();
        };
        // One a failed job holds back is refused: applied ahead of it, the
        // job would move or take what came after it.
        let (held, acts): (Vec<bool>, Vec<&Act>) = {
            let held: Vec<bool> = acts.iter().map(|a| self.desk_holds_back(&a.who)).collect();
            let free = acts.iter().zip(&held).filter(|(_, held)| !**held);
            let free = free.map(|(a, _)| a).collect();
            (held, free)
        };
        let mut made = self.desk_react_free(live, log, &acts).into_iter();
        (held.into_iter())
            .map(|held| match held {
                true => boxed(Err(StoreError::new("the chat log is busy"))),
                false => made.next().expect("one answer an act"),
            })
            .collect()
    }

    /// [`Self::desk_react_all`], of those no job holds back.
    fn desk_react_free(
        &self,
        live: &mut Live,
        log: &Arc<dyn ChatLog>,
        acts: &[&Act],
    ) -> Vec<Box<dyn Any + Send>> {
        let borrowed: Vec<ReactAct<'_>> = acts.iter().map(|a| a.borrowed()).collect();
        let together =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| log.react_all(&borrowed)));
        let now = self.clock.now();
        match together {
            Ok(Ok(all)) => {
                for (act, r) in acts.iter().zip(&all) {
                    if matches!(r, Reacted::Count(_)) {
                        live.owe(act.line, Owe::Summary, now);
                    }
                }
                return all.into_iter().map(|r| boxed(Ok(r))).collect();
            }
            Ok(Err(e)) => tracing::warn!(
                "chat log would not take {} reactions together: {e}",
                acts.len()
            ),
            Err(_) => tracing::warn!("chat log panicked under {} reactions together", acts.len()),
        }
        (borrowed.iter())
            .map(|a| {
                let alone = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| log.react(a)));
                // Whatever this one answers, its line may have changed in
                // the run that failed: owed a summary either way.
                if matches!(alone, Ok(Ok(_))) {
                    live.owe(a.line, Owe::Summary, now);
                }
                alone.map_or_else(|_| panicked(), boxed)
            })
            .collect()
    }
}
