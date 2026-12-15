//! A file as [`idb_db`](super::idb_db) stores it: its bytes, or the manifest of its chunks.

use js_sys::{Array, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use web_sys::IdbKeyRange;

/// The length of every chunk of a streamed file but its last.
pub(super) const CHUNK: usize = 1024 * 1024;

/// What is stored under the path of a file written as a stream.
pub(super) struct Manifest {
    pub(super) id: String,
    pub(super) len: u64,
    pub(super) modified_ms: u64,
    /// The length of its chunks: [`CHUNK`] for a streamed file (and for a manifest stored before
    /// chunks had other lengths), [`SLOT_CHUNK`] for a record store's slot.
    pub(super) chunk: u64,
}

/// The chunk length of a record store's slot: a commit rewrites the few chunks it touched.
pub(super) const SLOT_CHUNK: usize = 64 * 1024;

impl Manifest {
    /// Of a file begun now, with nothing in it.
    pub(super) fn begin(chunk: usize) -> Self {
        Self {
            id: uuid::Uuid::new_v4().simple().to_string(),
            len: 0,
            modified_ms: js_sys::Date::now() as u64,
            chunk: chunk as u64,
        }
    }

    pub(super) fn to_js(&self) -> Result<JsValue, JsValue> {
        let object = js_sys::Object::new();
        for (name, value) in [
            ("id", JsValue::from_str(&self.id)),
            ("len", JsValue::from_f64(self.len as f64)),
            ("modified", JsValue::from_f64(self.modified_ms as f64)),
            ("chunk", JsValue::from_f64(self.chunk as f64)),
        ] {
            let _set = Reflect::set(&object, &JsValue::from_str(name), &value)?;
        }
        Ok(object.into())
    }

    fn from_js(value: &JsValue) -> Result<Self, JsValue> {
        let field = |name: &str| Reflect::get(value, &JsValue::from_str(name));
        let number = |name: &str| -> Result<u64, JsValue> {
            let found = field(name)?.as_f64();
            found.map(|n| n as u64).ok_or_else(|| unreadable(name))
        };
        Ok(Self {
            id: field("id")?.as_string().ok_or_else(|| unreadable("id"))?,
            len: number("len")?,
            modified_ms: number("modified")?,
            chunk: match field("chunk")?.is_undefined() {
                true => CHUNK as u64,
                false => number("chunk")?,
            },
        })
    }

    pub(super) fn chunk_key(&self, index: u64) -> JsValue {
        Array::of2(
            &JsValue::from_str(&self.id),
            &JsValue::from_f64(index as f64),
        )
        .into()
    }

    /// The keys of the chunks `from` up to `to`, which is not among them.
    pub(super) fn chunks(&self, from: u64, to: u64) -> Result<IdbKeyRange, JsValue> {
        IdbKeyRange::bound_with_lower_open_and_upper_open(
            &self.chunk_key(from),
            &self.chunk_key(to),
            false,
            true,
        )
    }

    /// Every chunk written under the id, whatever `len` says: the manifest of a file given up
    /// part-way says 0.
    pub(super) fn all_chunks(&self) -> Result<IdbKeyRange, JsValue> {
        self.all_chunks_from(0)
    }

    /// Every chunk written under the id from `first` on.
    pub(super) fn all_chunks_from(&self, first: u64) -> Result<IdbKeyRange, JsValue> {
        const PAST_ANY_FILE: u64 = 1 << 40;
        self.chunks(first, PAST_ANY_FILE)
    }
}

fn unreadable(field: &str) -> JsValue {
    JsValue::from_str(&format!("a stored file's manifest has no readable {field}"))
}

/// A file as it is stored.
pub(super) enum Stored {
    Whole(Uint8Array),
    Chunked(Manifest),
}

impl Stored {
    pub(super) fn read(value: JsValue) -> Result<Option<Self>, JsValue> {
        if value.is_undefined() {
            return Ok(None);
        }
        match value.dyn_into::<Uint8Array>() {
            Ok(bytes) => Ok(Some(Stored::Whole(bytes))),
            Err(object) => Manifest::from_js(&object).map(|found| Some(Stored::Chunked(found))),
        }
    }
}
