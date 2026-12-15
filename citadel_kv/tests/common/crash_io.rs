//! A crash-injecting `BlockIo` pair over one shared "disk". Test-only: it lives under `tests/`.
//!
//! It keeps two images per slot: what the process sees (every write so far) and what is durable
//! (everything up to the last flush). A crash point stops the run after a given number of written
//! bytes (cutting the write it lands in) or before a given mutating call. Afterwards the disk can
//! be read as a process kill left it (every completed byte reached the OS) or as a power loss
//! left it (unflushed writes persisted as any subset, each possibly cut short).

use citadel_kv::{BlockIo, IoError};
use std::cell::RefCell;
use std::rc::Rc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashAt {
    Never,
    /// After this many bytes of `write_at`, across both slots.
    Byte(u64),
    /// Before this mutating call (`write_at`, `set_len`, `flush`), counted from 0.
    Call(u64),
}

/// How one unflushed change fared in a power loss.
#[derive(Debug, Clone, Copy)]
pub struct Persist {
    pub keep: bool,
    pub cut: u8,
    pub hole: bool,
}

#[derive(Debug, Clone)]
enum Pending {
    Write(u64, Vec<u8>),
    SetLen(u64),
}

#[derive(Debug, Default, Clone)]
struct Slot {
    seen: Vec<u8>,
    durable: Vec<u8>,
    pending: Vec<Pending>,
}

fn apply(image: &mut Vec<u8>, op: &Pending) {
    match op {
        Pending::Write(at, data) => {
            let (at, end) = (*at as usize, *at as usize + data.len());
            if image.len() < end {
                image.resize(end, 0);
            }
            image[at..end].copy_from_slice(data);
        }
        Pending::SetLen(len) => image.resize(*len as usize, 0),
    }
}

#[derive(Debug)]
pub struct Disk {
    slots: [Slot; 2],
    crash_at: CrashAt,
    bytes: u64,
    calls: u64,
    crashed: bool,
}

pub type SharedDisk = Rc<RefCell<Disk>>;

impl Disk {
    pub fn new(crash_at: CrashAt) -> SharedDisk {
        Rc::new(RefCell::new(Disk {
            slots: [Slot::default(), Slot::default()],
            crash_at,
            bytes: 0,
            calls: 0,
            crashed: false,
        }))
    }

    pub fn crashed(&self) -> bool {
        self.crashed
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes
    }

    pub fn calls(&self) -> u64 {
        self.calls
    }

    /// The images a process kill leaves.
    pub fn after_kill(&self) -> [Vec<u8>; 2] {
        [self.slots[0].seen.clone(), self.slots[1].seen.clone()]
    }

    /// The images a power loss leaves: `choose(i)` says whether the i-th unflushed change
    /// persisted, for a write how many of its bytes (a fraction out of 255), and whether a span
    /// in the middle of those never reached the disk (sectors of one write landing out of order).
    pub fn after_power_loss(&self, mut choose: impl FnMut(usize) -> Persist) -> [Vec<u8>; 2] {
        let mut n = 0;
        let mut image = |slot: &Slot| {
            let mut out = slot.durable.clone();
            for op in &slot.pending {
                let persist = choose(n);
                n += 1;
                match (persist.keep, op) {
                    (false, _) => {}
                    (true, Pending::Write(at, data)) => {
                        let cut = data.len() * persist.cut as usize / 255;
                        let (hole_at, hole_end) = match persist.hole {
                            true => (cut / 2, cut / 2 + cut / 4),
                            false => (cut, cut),
                        };
                        apply(&mut out, &Pending::Write(*at, data[..hole_at].to_vec()));
                        let tail = data[hole_end..cut].to_vec();
                        apply(&mut out, &Pending::Write(*at + hole_end as u64, tail));
                    }
                    (true, op) => apply(&mut out, op),
                }
            }
            out
        };
        [image(&self.slots[0]), image(&self.slots[1])]
    }

    fn call(&mut self) -> Result<(), IoError> {
        if self.crashed || self.crash_at == CrashAt::Call(self.calls) {
            self.crashed = true;
            return Err(IoError::new("crashed"));
        }
        self.calls += 1;
        Ok(())
    }
}

pub struct CrashIo {
    disk: SharedDisk,
    slot: usize,
}

impl CrashIo {
    pub fn pair(disk: &SharedDisk) -> [CrashIo; 2] {
        [0, 1].map(|slot| CrashIo {
            disk: disk.clone(),
            slot,
        })
    }
}

impl BlockIo for CrashIo {
    fn len(&self) -> Result<u64, IoError> {
        Ok(self.disk.borrow().slots[self.slot].seen.len() as u64)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let disk = self.disk.borrow();
        let seen = &disk.slots[self.slot].seen;
        let src = seen
            .get(offset as usize..offset as usize + buf.len())
            .ok_or_else(|| IoError::new("read past the end"))?;
        buf.copy_from_slice(src);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        let mut disk = self.disk.borrow_mut();
        disk.call()?;
        let mut data = data.to_vec();
        if let CrashAt::Byte(limit) = disk.crash_at {
            let room = limit.saturating_sub(disk.bytes) as usize;
            if room < data.len() {
                data.truncate(room);
                disk.crashed = true;
            }
        }
        disk.bytes += data.len() as u64;
        let op = Pending::Write(offset, data);
        let slot = &mut disk.slots[self.slot];
        apply(&mut slot.seen, &op);
        slot.pending.push(op);
        if disk.crashed {
            return Err(IoError::new("crashed mid-write"));
        }
        Ok(())
    }

    fn set_len(&mut self, len: u64) -> Result<(), IoError> {
        let mut disk = self.disk.borrow_mut();
        disk.call()?;
        let slot = &mut disk.slots[self.slot];
        apply(&mut slot.seen, &Pending::SetLen(len));
        slot.pending.push(Pending::SetLen(len));
        Ok(())
    }

    fn flush(&mut self) -> Result<(), IoError> {
        let mut disk = self.disk.borrow_mut();
        disk.call()?;
        let slot = &mut disk.slots[self.slot];
        for op in std::mem::take(&mut slot.pending) {
            apply(&mut slot.durable, &op);
        }
        Ok(())
    }
}
