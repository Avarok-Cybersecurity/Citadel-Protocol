#![allow(dead_code)]
//! A raw byte search of a browser file store: every file it lists, read whole, and for IndexedDB
//! every record in the database, chunks no listing shows included.
//! Include `raw_search.rs` beside it (as `raw_search`): the byte search is that one.
use crate::raw_search::holds;
use citadel_user::backend::file_io::FileIO;
use wasm_bindgen::prelude::*;

/// Every file under `home`, with its bytes.
pub async fn files(io: &dyn FileIO, home: &str) -> Vec<(String, Vec<u8>)> {
    let (mut found, mut dirs) = (Vec::new(), vec![home.to_string()]);
    while let Some(dir) = dirs.pop() {
        for entry in io.read_dir(&dir).await.unwrap() {
            match entry.is_file {
                true => {
                    let bytes = io.read_file(&entry.path).await.unwrap();
                    found.push((entry.path, bytes));
                }
                false => dirs.push(entry.path),
            }
        }
    }
    found
}

/// The files under `home` that hold any of `needles`.
pub async fn holding(io: &dyn FileIO, home: &str, needles: &[Vec<u8>]) -> Vec<String> {
    files(io, home)
        .await
        .into_iter()
        .filter(|(_, bytes)| needles.iter().any(|needle| holds(bytes, needle)))
        .map(|(path, _)| path)
        .collect()
}

#[wasm_bindgen(inline_js = r#"
export const raw_hits_any = (name, needles) => new Promise((resolve, reject) => {
  const opening = indexedDB.open(name);
  opening.onerror = () => reject(opening.error);
  opening.onsuccess = () => {
    const db = opening.result;
    const all = db.transaction('files').objectStore('files').getAll();
    all.onerror = () => reject(all.error);
    all.onsuccess = () => {
      db.close();
      const holds = (v, needle) => v instanceof Uint8Array && v.length >= needle.length &&
        v.some((_, i) => needle.every((b, j) => v[i + j] === b));
      resolve(all.result.filter((v) => needles.some((needle) => holds(v, needle))).length);
    };
  };
});
"#)]
extern "C" {
    #[wasm_bindgen(catch)]
    async fn raw_hits_any(name: &str, needles: js_sys::Array) -> Result<JsValue, JsValue>;
}

/// How many records of the IndexedDB database `name` hold any of `needles`.
pub async fn raw_hits(name: &str, needles: &[Vec<u8>]) -> usize {
    let array = js_sys::Array::new();
    for needle in needles {
        let _ = array.push(&js_sys::Uint8Array::from(needle.as_slice()));
    }
    raw_hits_any(name, array).await.unwrap().as_f64().unwrap() as usize
}
