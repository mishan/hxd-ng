//! The registry as the domain and the gateways see it: the store, less
//! the rows of a revoked key that a store error kept.
//!
//! A revoked key's rows are deleted when its revocation is applied, and a
//! failed delete is retried (`Core::sweep_devices`), but until then the
//! rows are still the store's, and both gateways read the rows they
//! deliver to and subscribe from the store. So the two reads that lead to
//! a delivery, [`PushStore::devices`] and [`PushStore::unsubscribed`],
//! leave out every row of a key the lists refuse now, and of a key still
//! to be taken here, whatever order the rows are written and deleted in.
//!
//! The pending keys are not kept across a restart. The operator's list
//! is applied at startup, which takes its keys' rows again; a
//! registrar's at the first records sweep, which reads the lists of
//! every identity with rows here.

use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use super::queued::Queued;
use super::{Device, DeviceId, PushStore, Registered, SidecarRecord, Unrevoked};
use crate::inbox::{Mailbox, StoreError};
use crate::outbox::{MailboxKey, StoreQueue};
use crate::revoked::Refused;

pub(crate) struct Revoking {
    pub(super) store: Queued,
    /// Revoked keys whose rows a store error kept, and a count of every
    /// change to them. Each key carries the count it was added at, so a
    /// retry that took its rows before it was added again does not
    /// forget it; and a read that sees the count move while it reads
    /// reads again (`live`). Every change to the set must bump it.
    pub(crate) pending: Mutex<(u64, Vec<(u64, Unrevoked)>)>,
    /// The core's lists.
    pub(super) revoked: Arc<RwLock<Refused>>,
}

impl Revoking {
    pub(crate) fn new(store: Arc<dyn PushStore>, revoked: Arc<RwLock<Refused>>) -> Self {
        Revoking {
            store: Queued::new(store),
            pending: Mutex::default(),
            revoked,
        }
    }

    /// From here on each write, and each read of one mailbox's, takes its
    /// place on the store's writer.
    pub(crate) fn queue_through(&self, queue: StoreQueue) {
        let _ = self.store.queue.set(queue);
    }

    /// How many writes wait their turn.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.store.queue.get().map_or(0, StoreQueue::waiting)
    }

    /// The rows of each pending key taken from `store`, but of one lifted
    /// since, which is forgotten.
    pub(super) fn take_pending(&self, store: &dyn PushStore) -> Vec<Device> {
        let keys = {
            let refused = self.revoked.read().unwrap();
            let (changes, pending) = &mut *self.pending.lock().unwrap();
            let held = pending.len();
            pending.retain(|(_, k)| !refused.lifts(k));
            if pending.len() != held {
                *changes += 1;
            }
            pending.clone()
        };
        let mut rows = Vec::new();
        for (added, key) in keys {
            let forget = match key.take(store) {
                Ok(taken) => {
                    rows.extend(taken);
                    true
                }
                Err(e) => {
                    tracing::warn!("push: forgetting a revoked key's devices: {e}");
                    self.revoked.read().unwrap().lifts(&key)
                }
            };
            if forget {
                let (changes, pending) = &mut *self.pending.lock().unwrap();
                pending.retain(|entry| *entry != (added, key));
                *changes += 1;
            }
        }
        rows
    }

    /// What `read` answers, less the rows of a revoked key: by the lists
    /// after it reads, and by the keys pending before it does, which only
    /// stand for the whole read if none changed meanwhile. A key added
    /// during the read may have rows in it, and one taken may have had
    /// them read before they went, so then it reads again. Each change
    /// follows a revocation, a lift or a retry, so the reads settle: the
    /// loop is bounded only by how often those happen.
    fn live(
        &self,
        read: impl Fn() -> Result<Vec<Device>, StoreError>,
    ) -> Result<Vec<Device>, StoreError> {
        loop {
            let (changes, pending) = self.pending.lock().unwrap().clone();
            let mut rows = read()?;
            if self.pending.lock().unwrap().0 != changes {
                continue;
            }
            let refused = self.revoked.read().unwrap();
            rows.retain(|d| !refused.refuses_row(d) && !pending.iter().any(|(_, k)| k.made(d)));
            return Ok(rows);
        }
    }
}

impl Unrevoked {
    /// Did this key's device register `d`?
    fn made(&self, d: &Device) -> bool {
        match self {
            Unrevoked::LocalDevice(device) => d.devid == DeviceId::of_device(device),
            Unrevoked::PublishedDevice(i, device) => {
                d.devid == DeviceId::of_device(device) && d.owner.fingerprint == Some(*i)
            }
            Unrevoked::LocalIdentity(i) | Unrevoked::PublishedIdentity(i) => {
                d.owner.fingerprint == Some(*i) && d.devid.is_device_fingerprint()
            }
            Unrevoked::PublishedFloor(i, floor) => {
                d.owner.fingerprint == Some(*i)
                    && d.devid.is_device_fingerprint()
                    && d.epoch < *floor
            }
        }
    }
}

impl PushStore for Revoking {
    fn devices(&self, owner: &Mailbox, now: SystemTime) -> Result<Vec<Device>, StoreError> {
        self.live(|| self.store.devices(owner, now))
    }

    fn unsubscribed(&self, now: SystemTime) -> Result<Vec<Device>, StoreError> {
        self.live(|| self.store.store.unsubscribed(now))
    }

    fn register(
        &self,
        device: &Device,
        max: usize,
    ) -> Result<(Registered, Vec<Device>), StoreError> {
        let names = vec![(&device.owner).into()];
        let device = device.clone();
        self.store.write(names, move |s| s.register(&device, max))
    }

    fn unregister(&self, owner: &Mailbox, devid: &DeviceId) -> Result<Option<Device>, StoreError> {
        let names = vec![owner.into()];
        let owner = owner.clone();
        let devid = devid.clone();
        self.store
            .write(names, move |s| s.unregister(&owner, &devid))
    }

    fn retire(
        &self,
        owner: &Mailbox,
        devid: &DeviceId,
        endpoint: &str,
    ) -> Result<bool, StoreError> {
        let names = vec![owner.into()];
        let owner = owner.clone();
        let devid = devid.clone();
        let endpoint = endpoint.to_owned();
        self.store
            .write(names, move |s| s.retire(&owner, &devid, &endpoint))
    }

    fn devices_clear(&self) -> Result<usize, StoreError> {
        let names = Vec::new();
        self.store.write(names, move |s| s.devices_clear())
    }

    fn any_devices(&self) -> Result<bool, StoreError> {
        self.store.store.any_devices()
    }

    fn unregister_all(&self, owner: &Mailbox) -> Result<Vec<Device>, StoreError> {
        let names = vec![owner.into()];
        let owner = owner.clone();
        self.store.write(names, move |s| s.unregister_all(&owner))
    }

    fn touch(&self, owner: &Mailbox, devid: &DeviceId, at: SystemTime) -> Result<(), StoreError> {
        // Under no name, as `set_delivery_point`: a delivery reading the
        // mailbox does not wait on a stamp of a row it has, or has not.
        let names = Vec::new();
        let owner = owner.clone();
        let devid = devid.clone();
        self.store
            .write(names, move |s| s.touch(&owner, &devid, at))
    }

    fn sweep_expired(&self, now: SystemTime) -> Result<Vec<Device>, StoreError> {
        let names = Vec::new();
        self.store.write(names, move |s| s.sweep_expired(now))
    }

    fn devices_claim(
        &self,
        login: &str,
        fingerprint: &[u8; 32],
    ) -> Result<Vec<Device>, StoreError> {
        let names = vec![
            MailboxKey::Login(login.into()),
            MailboxKey::Key(*fingerprint),
        ];
        let login = login.to_owned();
        let fingerprint = *fingerprint;
        self.store
            .write(names, move |s| s.devices_claim(&login, &fingerprint))
    }

    fn devices_rotate(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<Vec<Device>, StoreError> {
        let names = vec![MailboxKey::Key(*from), MailboxKey::Key(*to)];
        let from = *from;
        let to = *to;
        self.store
            .write(names, move |s| s.devices_rotate(&from, &to))
    }

    fn devices_revoke_device(
        &self,
        identity: Option<&[u8; 32]>,
        devid: &DeviceId,
    ) -> Result<Vec<Device>, StoreError> {
        let names = Vec::new();
        let identity = identity.copied();
        let devid = devid.clone();
        self.store.write(names, move |s| {
            s.devices_revoke_device(identity.as_ref(), &devid)
        })
    }

    fn devices_revoke_identity(&self, identity: &[u8; 32]) -> Result<Vec<Device>, StoreError> {
        let names = Vec::new();
        let identity = *identity;
        self.store
            .write(names, move |s| s.devices_revoke_identity(&identity))
    }

    fn devices_revoke_below(
        &self,
        identity: &[u8; 32],
        floor: u64,
    ) -> Result<Vec<Device>, StoreError> {
        let names = Vec::new();
        let identity = *identity;
        self.store
            .write(names, move |s| s.devices_revoke_below(&identity, floor))
    }

    fn device_identities(&self) -> Result<Vec<[u8; 32]>, StoreError> {
        self.store.store.device_identities()
    }

    fn devices_purge(&self, of: &[Mailbox]) -> Result<Vec<Device>, StoreError> {
        let names = of.iter().map(MailboxKey::from).collect();
        let of = of.to_vec();
        self.store.write(names, move |s| s.devices_purge(&of))
    }

    fn set_delivery_point(
        &self,
        device: &Device,
        delivery_point: &str,
    ) -> Result<bool, StoreError> {
        let names = Vec::new();
        let device = device.clone();
        let delivery_point = delivery_point.to_owned();
        self.store.write(names, move |s| {
            s.set_delivery_point(&device, &delivery_point)
        })
    }

    fn clear_delivery_point(
        &self,
        owner: &Mailbox,
        delivery_point: &str,
    ) -> Result<usize, StoreError> {
        let names = vec![owner.into()];
        let owner = owner.clone();
        let delivery_point = delivery_point.to_owned();
        self.store.write(names, move |s| {
            s.clear_delivery_point(&owner, &delivery_point)
        })
    }

    fn clear_delivery_points(&self) -> Result<usize, StoreError> {
        let names = Vec::new();
        self.store.write(names, move |s| s.clear_delivery_points())
    }

    fn retire_delivery_point(
        &self,
        owner: &Mailbox,
        delivery_point: &str,
    ) -> Result<Vec<Device>, StoreError> {
        let names = vec![owner.into()];
        let owner = owner.clone();
        let delivery_point = delivery_point.to_owned();
        self.store.write(names, move |s| {
            s.retire_delivery_point(&owner, &delivery_point)
        })
    }

    fn sidecar(&self) -> Result<Option<SidecarRecord>, StoreError> {
        self.store.store.sidecar()
    }

    fn set_sidecar(&self, record: &SidecarRecord) -> Result<(), StoreError> {
        let names = Vec::new();
        let record = record.clone();
        self.store.write(names, move |s| s.set_sidecar(&record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::MemoryDevices;
    use crate::revoked::Published;

    /// A row below a floor the lists hold is hidden with no key pending,
    /// as between a floor's install and the delete that takes its rows.
    #[test]
    fn a_floor_installed_hides_the_rows_below_it() {
        let identity = [7; 32];
        let store = Arc::new(MemoryDevices::new());
        let owner = Mailbox::identified("bob", identity);
        for (device, epoch) in [([1; 32], 1), ([2; 32], 2)] {
            let row = Device {
                owner: owner.clone(),
                devid: DeviceId::of_device(&device),
                endpoint: "https://push.example/1".into(),
                p256dh: [4; 65],
                auth: [9; 16],
                expires: None,
                registered_at: SystemTime::now(),
                last_push_at: None,
                delivery_point: None,
                epoch,
            };
            store.register(&row, 8).unwrap();
        }
        let refused = Arc::new(RwLock::new(Refused::default()));
        refused.write().unwrap().published = Published {
            floors: [(identity, 2)].into(),
            ..Published::default()
        };
        let revoking = Revoking::new(store, refused);
        let rows = revoking.devices(&owner, SystemTime::now()).unwrap();
        assert_eq!(
            rows.iter().map(|d| d.epoch).collect::<Vec<_>>(),
            [2],
            "the row at the floor alone"
        );
    }
}
