//! The symmetric AEAD layers (AES-256-GCM, ChaCha20-Poly1305, Ascon-80pq). Each cipher seals a
//! slice in place and hands back its 16-byte tag, which goes after the ciphertext; the buffer
//! handling around that is written once, here, for all of them.
use crate::bytes_in_place::AeadBuffer;
use citadel_types::errors::Error;

/// The authentication tag every symmetric layer appends.
pub const TAG_LEN: usize = 16;

/// A seal that could not be made, or a ciphertext that did not authenticate. Deliberately carries
/// nothing about why.
#[derive(Debug)]
pub struct AeadFailure;

/// A cipher that seals a slice in place, returning the tag, and opens it against one.
pub trait DetachedAead: Send + Sync {
    /// The nonce bytes the cipher reads: the leading bytes of the nonce it is handed.
    const NONCE_LEN: usize;

    /// `nonce` is exactly [`Self::NONCE_LEN`] bytes.
    fn seal(&self, nonce: &[u8], ad: &[u8], buf: &mut [u8]) -> Result<[u8; TAG_LEN], AeadFailure>;

    /// `nonce` is exactly [`Self::NONCE_LEN`] bytes. On `Err` the contents of `buf` are unspecified.
    fn open(
        &self,
        nonce: &[u8],
        ad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadFailure>;
}

fn nonce_prefix<C: DetachedAead>(nonce: &[u8]) -> Result<&[u8], Error> {
    nonce
        .get(..C::NONCE_LEN)
        .ok_or_else(|| citadel_io::error!(citadel_io::ErrorCode::NonceTooShort))
}

/// Seals `buf[header_len..]`, authenticating `buf[..header_len]`, and appends the tag. Nothing is
/// copied or allocated beyond the room the tag needs.
pub fn seal_after_header<C: DetachedAead>(
    cipher: &C,
    nonce: &[u8],
    header_len: usize,
    buf: &mut dyn AeadBuffer,
) -> Result<(), Error> {
    let nonce = nonce_prefix::<C>(nonce)?;
    let bytes = buf.as_mut();
    if header_len > bytes.len() {
        return Err(citadel_io::error!(citadel_io::ErrorCode::BadWindowRange));
    }
    let (header, payload) = bytes.split_at_mut(header_len);
    let tag = cipher.seal(nonce, header, payload).map_err(|_| {
        log::error!(target: "citadel", "AEAD seal failed");
        Error::encryption_failure()
    })?;
    buf.append(&tag)
}

/// Seals all of `buf`, authenticating `ad`, and appends the tag.
pub fn seal<C: DetachedAead>(
    cipher: &C,
    nonce: &[u8],
    ad: &[u8],
    buf: &mut dyn AeadBuffer,
) -> Result<(), Error> {
    let nonce = nonce_prefix::<C>(nonce)?;
    let tag = cipher.seal(nonce, ad, buf.as_mut()).map_err(|_| {
        log::error!(target: "citadel", "AEAD seal failed");
        Error::encryption_failure()
    })?;
    buf.append(&tag)
}

/// Opens `buf` (ciphertext then tag) against `ad` and takes the tag off.
pub fn open<C: DetachedAead>(
    cipher: &C,
    nonce: &[u8],
    ad: &[u8],
    buf: &mut dyn AeadBuffer,
) -> Result<(), Error> {
    let nonce = nonce_prefix::<C>(nonce)?;
    let tagless_len = buf
        .len_bytes()
        .checked_sub(TAG_LEN)
        .ok_or_else(Error::encryption_failure)?;
    let (ciphertext, tag) = buf.as_mut().split_at_mut(tagless_len);
    let tag: &[u8; TAG_LEN] = (&*tag)
        .try_into()
        .map_err(|_| Error::encryption_failure())?;
    cipher.open(nonce, ad, ciphertext, tag).map_err(|_| {
        log::error!(target: "citadel", "AEAD open failed");
        Error::encryption_failure()
    })?;
    buf.truncate_to(tagless_len);
    Ok(())
}

fn tag_array(tag: &[u8]) -> [u8; TAG_LEN] {
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(tag);
    out
}

impl DetachedAead for aes_gcm::Aes256Gcm {
    const NONCE_LEN: usize = citadel_types::crypto::AES_GCM_NONCE_LENGTH_BYTES;

    fn seal(&self, nonce: &[u8], ad: &[u8], buf: &mut [u8]) -> Result<[u8; TAG_LEN], AeadFailure> {
        use aes_gcm::aead::AeadInOut;
        let nonce = nonce.try_into().map_err(|_| AeadFailure)?;
        self.encrypt_inout_detached(nonce, ad, buf.into())
            .map(|tag| tag_array(&tag))
            .map_err(|_| AeadFailure)
    }

    fn open(
        &self,
        nonce: &[u8],
        ad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadFailure> {
        use aes_gcm::aead::AeadInOut;
        let nonce = nonce.try_into().map_err(|_| AeadFailure)?;
        self.decrypt_inout_detached(nonce, ad, buf.into(), tag.into())
            .map_err(|_| AeadFailure)
    }
}

impl DetachedAead for chacha20poly1305::ChaCha20Poly1305 {
    const NONCE_LEN: usize = citadel_types::crypto::CHA_CHA_NONCE_LENGTH_BYTES;

    fn seal(&self, nonce: &[u8], ad: &[u8], buf: &mut [u8]) -> Result<[u8; TAG_LEN], AeadFailure> {
        use chacha20poly1305::aead::AeadInOut;
        let nonce = nonce.try_into().map_err(|_| AeadFailure)?;
        self.encrypt_inout_detached(nonce, ad, buf.into())
            .map(|tag| tag_array(&tag))
            .map_err(|_| AeadFailure)
    }

    fn open(
        &self,
        nonce: &[u8],
        ad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadFailure> {
        use chacha20poly1305::aead::AeadInOut;
        let nonce = nonce.try_into().map_err(|_| AeadFailure)?;
        self.decrypt_inout_detached(nonce, ad, buf.into(), tag.into())
            .map_err(|_| AeadFailure)
    }
}

impl DetachedAead for ascon_aead::Ascon80pq {
    const NONCE_LEN: usize = citadel_types::crypto::ASCON_NONCE_LENGTH_BYTES;

    fn seal(&self, nonce: &[u8], ad: &[u8], buf: &mut [u8]) -> Result<[u8; TAG_LEN], AeadFailure> {
        use ascon_aead::aead::AeadInPlace;
        let nonce = ascon_aead::Nonce::<ascon_aead::Ascon80pq>::from_slice(nonce);
        self.encrypt_in_place_detached(nonce, ad, buf)
            .map(|tag| tag_array(&tag))
            .map_err(|_| AeadFailure)
    }

    fn open(
        &self,
        nonce: &[u8],
        ad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadFailure> {
        use ascon_aead::aead::AeadInPlace;
        let nonce = ascon_aead::Nonce::<ascon_aead::Ascon80pq>::from_slice(nonce);
        let tag = ascon_aead::Tag::<ascon_aead::Ascon80pq>::from_slice(tag);
        self.decrypt_in_place_detached(nonce, ad, buf, tag)
            .map_err(|_| AeadFailure)
    }
}
