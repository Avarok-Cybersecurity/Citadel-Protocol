//! What a store's slots may hold of the records the test policy purges: the live value of each,
//! once, and no older value, in either slot. (A deletion that removed nothing stays in the log: it
//! holds a key name and no value, and killed nothing to purge.)

use super::{purged_key, Model};
use citadel_kv::codec::OpRef;
use citadel_kv::recovery::scan;
use citadel_kv::{MemIo, Store};

/// Fails unless the slot not in force is empty and the one in force holds, of the purged records,
/// exactly one put of each live value.
pub fn holds_no_dead_purged_bytes(store: &mut Store<MemIo>, model: &Model) {
    let (slots, active) = store.slots_mut();
    assert!(
        slots[1 - active].bytes().is_empty(),
        "the slot not in force holds {} bytes",
        slots[1 - active].bytes().len()
    );
    let found = scan(active, slots[active].bytes())
        .expect("the slot in force scans")
        .expect("the slot in force is usable");
    let mut seen = Model::new();
    for (_, frame) in &found.frames {
        for op in &frame.ops {
            match *op {
                OpRef::Put { key, value, .. } if purged_key(key) => {
                    assert_eq!(model.get(key).map(Vec::as_slice), Some(value), "dead put");
                    assert!(seen.insert(key.to_vec(), value.to_vec()).is_none(), "twice");
                }
                _ => {}
            }
        }
    }
    let live: Model = model
        .iter()
        .filter(|(key, _)| purged_key(key))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    assert_eq!(seen, live, "a live purged record is missing from the slot");
}
