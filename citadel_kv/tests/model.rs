//! Any sequence of batches, compactions and reopens reads back exactly as a `BTreeMap` would.

mod common;

use citadel_kv::{MemIo, Store};
use common::{apply_model, contents, policy, steps, Model, Step};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]
    #[test]
    fn store_matches_model(steps in steps(40), min_bytes in 0u64..600) {
        let policy = policy(min_bytes);
        let (mut store, report) = Store::open([MemIo::new(vec![]), MemIo::new(vec![])], policy).unwrap();
        prop_assert!(report.initialised);
        let mut model = Model::new();
        for step in &steps {
            match step {
                Step::Commit(batch) => {
                    store.commit(batch).unwrap();
                    apply_model(&mut model, batch);
                }
                Step::Compact => store.compact().unwrap(),
                Step::Reopen => {
                    let (reopened, report) = Store::open(store.into_slots(), policy).unwrap();
                    prop_assert_eq!(report.torn_tail_at, None);
                    store = reopened;
                }
            }
            prop_assert_eq!(&contents(&store), &model);
            let stats = store.stats();
            prop_assert_eq!(stats.entries, model.len());
            prop_assert!(stats.live_bytes <= stats.data_len);
        }
    }
}
