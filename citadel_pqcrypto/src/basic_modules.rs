//! The AEAD modules of the three symmetric ciphers, each a thin [`crate::encryption::AeadModule`]
//! over the cipher's [`crate::symmetric::DetachedAead`].

pub mod aes_impl {
    use crate::PostQuantumMetaKex;

    pub struct AesModule {
        pub aead: aes_gcm::Aes256Gcm,
        pub kex: PostQuantumMetaKex,
    }

    crate::impl_basic_aead_module!(AesModule);
}

pub mod chacha_impl {
    use crate::PostQuantumMetaKex;

    pub struct ChaChaModule {
        pub aead: crate::chacha_batched::ChaCha20Poly1305Batched,
        pub kex: PostQuantumMetaKex,
    }

    crate::impl_basic_aead_module!(ChaChaModule);
}

pub mod ascon_impl {
    use crate::PostQuantumMetaKex;

    pub struct AsconModule {
        pub aead: ascon_aead::Ascon80pq,
        pub kex: PostQuantumMetaKex,
    }

    crate::impl_basic_aead_module!(AsconModule);
}

/// An [`AeadModule`] over a field `aead` that implements [`crate::symmetric::DetachedAead`]. Local
/// encryption is the same symmetric seal; only the hybrid module has a separate local path.
#[macro_export]
macro_rules! impl_basic_aead_module {
    ($val:ty) => {
        impl $crate::encryption::AeadModule for $val {
            fn encrypt_in_place(
                &self,
                nonce: &[u8],
                ad: &[u8],
                input: &mut dyn $crate::bytes_in_place::AeadBuffer,
            ) -> Result<(), citadel_types::errors::Error> {
                $crate::symmetric::seal(&self.aead, nonce, ad, input)
            }

            fn decrypt_in_place(
                &self,
                nonce: &[u8],
                ad: &[u8],
                input: &mut dyn $crate::bytes_in_place::AeadBuffer,
            ) -> Result<(), citadel_types::errors::Error> {
                $crate::symmetric::open(&self.aead, nonce, ad, input)
            }

            fn seal_after_header(
                &self,
                nonce: &[u8],
                header_len: usize,
                buf: &mut dyn $crate::bytes_in_place::AeadBuffer,
            ) -> Result<(), citadel_types::errors::Error> {
                $crate::symmetric::seal_after_header(&self.aead, nonce, header_len, buf)
            }

            fn local_user_encrypt_in_place(
                &self,
                nonce: &[u8],
                ad: &[u8],
                input: &mut dyn $crate::bytes_in_place::AeadBuffer,
            ) -> Result<(), citadel_types::errors::Error> {
                self.encrypt_in_place(nonce, ad, input)
            }

            fn local_user_decrypt_in_place(
                &self,
                nonce: &[u8],
                ad: &[u8],
                input: &mut dyn $crate::bytes_in_place::AeadBuffer,
            ) -> Result<(), citadel_types::errors::Error> {
                self.decrypt_in_place(nonce, ad, input)
            }
        }
    };
}
