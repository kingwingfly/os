//! What `web/upload.mjs` and `web/gui/media-broker.js` need from Rust as `window.osUploads`:
//! the chunk size, max file size, and SHA-384 hashing of files read slice by slice.

use sha2::{Digest, Sha384};
use wasm_bindgen::{JsValue, closure::Closure, prelude::wasm_bindgen};

/// Cap the reusable WASM scratch buffer at one 64 KiB page so hashing multi-megabyte upload
/// chunks never grows linear memory by 8 MiB per chunk.
const SCRATCH_CAP: usize = 64 * 1024;

fn hex(digest: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(digest.len() * 2);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn feed_chunks<F>(hasher: &mut Sha384, scratch: &mut Vec<u8>, total: usize, mut copy_range: F)
where
    F: FnMut(usize, usize, &mut [u8]),
{
    if total == 0 {
        return;
    }
    let chunk_cap = total.min(SCRATCH_CAP);
    if scratch.len() < chunk_cap {
        scratch.resize(chunk_cap, 0);
    }
    let mut offset = 0;
    while offset < total {
        let end = (offset + chunk_cap).min(total);
        let len = end - offset;
        let dst = &mut scratch[..len];
        copy_range(offset, end, dst);
        hasher.update(dst);
        offset = end;
    }
}

fn copy_uint8_range(
    bytes: &js_sys::Uint8Array,
    total: usize,
    start: usize,
    end: usize,
    dst: &mut [u8],
) {
    if start == 0 && end == total {
        bytes.copy_to(dst);
    } else {
        bytes.subarray(start as u32, end as u32).copy_to(dst);
    }
}

/// A SHA-384 hasher exposed to JavaScript: `update(bytes)`, then `hex()`, which finishes it.
///
/// Reuses one bounded scratch buffer across chunks (freed on `hex()`) and relies on
/// `wasm-bindgen`'s `FinalizationRegistry` rather than leaking JS closures per upload.
#[wasm_bindgen]
pub struct UploadHasher {
    state: Option<Sha384>,
    scratch: Vec<u8>,
}

impl UploadHasher {
    fn new() -> Self {
        Self {
            state: Some(Sha384::new()),
            scratch: Vec::new(),
        }
    }

    fn update_with<F>(&mut self, total: usize, copy_range: F)
    where
        F: FnMut(usize, usize, &mut [u8]),
    {
        let Some(hasher) = self.state.as_mut() else {
            return;
        };
        feed_chunks(hasher, &mut self.scratch, total, copy_range);
    }
}

#[wasm_bindgen]
impl UploadHasher {
    pub fn update(&mut self, bytes: &js_sys::Uint8Array) {
        let total = bytes.length() as usize;
        self.update_with(total, |start, end, dst| {
            copy_uint8_range(bytes, total, start, end, dst);
        });
    }

    pub fn hex(&mut self) -> String {
        self.scratch = Vec::new();
        self.state
            .take()
            .map(|hasher| hex(&hasher.finalize()))
            .unwrap_or_default()
    }
}

fn hasher() -> UploadHasher {
    UploadHasher::new()
}

/// Make `window.osUploads`.
pub fn register() {
    let digest384 =
        Closure::<dyn Fn(js_sys::Uint8Array) -> String>::new(|bytes: js_sys::Uint8Array| {
            let mut hasher = Sha384::new();
            let mut scratch = Vec::new();
            let total = bytes.length() as usize;
            feed_chunks(&mut hasher, &mut scratch, total, |start, end, dst| {
                copy_uint8_range(&bytes, total, start, end, dst);
            });
            hex(&hasher.finalize())
        });
    let new_hasher = Closure::<dyn Fn() -> UploadHasher>::new(hasher);
    let api = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&api, &"sha384".into(), &digest384.into_js_value());
    let _ = js_sys::Reflect::set(&api, &"hasher".into(), &new_hasher.into_js_value());
    let _ = js_sys::Reflect::set(
        &api,
        &"chunkSize".into(),
        &JsValue::from_f64(os_core::CHUNK_SIZE as f64),
    );
    let _ = js_sys::Reflect::set(
        &api,
        &"maxFile".into(),
        &JsValue::from_f64(os_core::MAX_FILE as f64),
    );
    if let Some(window) = web_sys::window() {
        let _ = js_sys::Reflect::set(&window, &JsValue::from_str("osUploads"), &api);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update_bytes(hasher: &mut UploadHasher, data: &[u8]) {
        hasher.update_with(data.len(), |start, end, dst| {
            dst.copy_from_slice(&data[start..end]);
        });
    }

    #[test]
    fn digests_are_lowercase_hex() {
        assert_eq!(
            hex(&Sha384::digest(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn upload_hasher_reuses_bounded_scratch_and_finishes_once() {
        let mut empty = hasher();
        update_bytes(&mut empty, &[]);
        assert_eq!(empty.scratch.capacity(), 0);
        assert_eq!(empty.hex(), hex(&Sha384::digest(b"")));
        assert_eq!(empty.hex(), "");

        let payload: Vec<u8> = (0..(SCRATCH_CAP * 2 + 123))
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        let mut h = hasher();
        update_bytes(&mut h, &payload[..SCRATCH_CAP + 17]);
        let ptr = h.scratch.as_ptr();
        let cap = h.scratch.capacity();
        assert_eq!(h.scratch.len(), SCRATCH_CAP);

        // Subsequent smaller and larger chunks reuse the exact same scratch allocation.
        update_bytes(&mut h, &payload[SCRATCH_CAP + 17..SCRATCH_CAP + 40]);
        assert_eq!(h.scratch.as_ptr(), ptr);
        assert_eq!(h.scratch.capacity(), cap);

        update_bytes(&mut h, &payload[SCRATCH_CAP + 40..]);
        assert_eq!(h.scratch.as_ptr(), ptr);
        assert_eq!(h.scratch.capacity(), cap);

        assert_eq!(h.hex(), hex(&Sha384::digest(&payload)));
        assert_eq!(h.scratch.capacity(), 0);
        // Subsequent updates and hex calls after finalization are safe no-ops.
        update_bytes(&mut h, b"ignored");
        assert_eq!(h.scratch.capacity(), 0);
        assert_eq!(h.hex(), "");
    }
}
