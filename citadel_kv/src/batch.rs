//! A batch of changes, committed as one frame: all of it or none of it.

use alloc::vec::Vec;

/// One change to the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Stores `value` under `key`, replacing what was there.
    Put {
        /// The record's key.
        key: Vec<u8>,
        /// The record's value.
        value: Vec<u8>,
    },
    /// Removes the record under `key`, if any.
    Delete {
        /// The record's key.
        key: Vec<u8>,
    },
    /// Removes every record whose key starts with `prefix`.
    DeletePrefix {
        /// The prefix of the keys to remove.
        prefix: Vec<u8>,
    },
}

/// Changes applied in order, atomically.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Batch {
    ops: Vec<Op>,
}

impl Batch {
    /// A batch with no changes yet.
    pub fn new() -> Self {
        Self { ops: Vec::new() }
    }

    /// Adds a [`Op::Put`].
    pub fn put(&mut self, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> &mut Self {
        self.ops.push(Op::Put {
            key: key.into(),
            value: value.into(),
        });
        self
    }

    /// Adds a [`Op::Delete`].
    pub fn delete(&mut self, key: impl Into<Vec<u8>>) -> &mut Self {
        self.ops.push(Op::Delete { key: key.into() });
        self
    }

    /// Adds a [`Op::DeletePrefix`].
    pub fn delete_prefix(&mut self, prefix: impl Into<Vec<u8>>) -> &mut Self {
        self.ops.push(Op::DeletePrefix {
            prefix: prefix.into(),
        });
        self
    }

    /// Adds `op`.
    pub fn push(&mut self, op: Op) -> &mut Self {
        self.ops.push(op);
        self
    }

    /// The changes, in order.
    pub fn ops(&self) -> &[Op] {
        &self.ops
    }

    /// Whether the batch changes nothing.
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}
