//! # Streaming Cryptographic Scrambler
//!
//! This module provides asynchronous streaming encryption and scrambling capabilities for large data sources.
//! It enables secure transmission of data streams by breaking them into encrypted groups and managing their
//! transmission with backpressure support.
//!
//! ## Features
//! - Asynchronous streaming encryption of large data sources
//! - Support for file-based and in-memory data sources
//! - Configurable group sizes for optimal performance
//! - Backpressure support through async/await
//! - Custom header inscription for packets
//! - Progress tracking and cancellation support
//!
//! ## Important Notes
//! - Maximum group size is limited to prevent excessive memory usage
//! - Sources are consumed during streaming and cannot be reused
//! - Implements efficient buffering for optimal performance
//! - Supports both filesystem and in-memory sources
//!
//! ## Related Components
//! - [`crypt_splitter`](crate::scramble::crypt_splitter): Core encryption and packet splitting
//! - [`EntropyBank`](crate::ratchets::entropy_bank::EntropyBank): Cryptographic entropy source
//! - [`PacketVector`](crate::packet_vector::PacketVector): Packet orientation management
//! - [`StackedRatchet`](crate::ratchets::stacked::ratchet::StackedRatchet): Key management

use bytes::BytesMut;
use citadel_io::tokio;
use futures::task::Context;
use std::io::{BufReader, Read};
use std::path::PathBuf;
use std::pin::Pin;
use tokio::sync::mpsc::Sender as GroupChanneler;
use tokio::sync::oneshot::Receiver;

use super::async_source::AsyncObjectStream;
use crate::packet_vector::PacketVector;
use crate::ratchets::entropy_bank::EntropyBank;
use crate::revfs_seal::RevfsKey;
use crate::scramble::crypt_splitter::{
    par_scramble_encrypt_group, GroupSenderDevice, RevfsGroupSeal,
};
use crate::scramble::wave_binding::WaveBinding;

use crate::misc::CryptError;
use crate::ratchets::Ratchet;
use citadel_io::tokio_stream::{Stream, StreamExt};
use citadel_io::Mutex;
use citadel_types::crypto::SecurityLevel;
use citadel_types::prelude::ObjectId;
use citadel_types::proto::{object_length, ObjectLength, TransferType};
use futures::Future;
use num_integer::Integer;
use std::sync::Arc;
use std::task::Poll;
use zeroize::Zeroizing;

/// 3Mb per group
pub const MAX_BYTES_PER_GROUP: usize = crate::scramble::crypt_splitter::MAX_BYTES_PER_GROUP;
/// The plaintext bytes of each group of an object whose sender names no group size.
pub const DEFAULT_BYTES_PER_GROUP: usize = 1024 * 1024 * 3;

/// Used for streaming sources of a fixed size
pub trait FixedSizedSource: Read + Send + 'static {
    fn length(&self) -> std::io::Result<u64>;
}

#[cfg(feature = "filesystem")]
impl FixedSizedSource for std::fs::File {
    fn length(&self) -> std::io::Result<u64> {
        self.metadata().map(|r| r.len())
    }
}

/// Generic function for inscribing headers on packets
pub trait HeaderInscriberFn:
    for<'a> Fn(&'a PacketVector, &'a EntropyBank, ObjectId, u64, &'a mut BytesMut)
    + Send
    + Sync
    + 'static
{
}
impl<
        T: for<'a> Fn(&'a PacketVector, &'a EntropyBank, ObjectId, u64, &'a mut BytesMut)
            + Send
            + Sync
            + 'static,
    > HeaderInscriberFn for T
{
}

#[auto_impl::auto_impl(Box)]
pub trait ObjectSource: Send + Sync + 'static {
    fn try_get_stream(&mut self) -> Result<Box<dyn FixedSizedSource>, CryptError>;
    fn get_source_name(&self) -> Result<String, CryptError>;
    fn path(&self) -> Option<PathBuf>;
    /// The group size this source must be sent in. A stored RE-VFS object is data its owner
    /// encrypted group by group, which decrypts only in the groups it was encrypted in; any
    /// other source may be split as the sender chooses.
    fn required_group_size(&self) -> Option<usize> {
        None
    }
    /// The object as an asynchronous stream, for a source that cannot read where it is called.
    /// `None` for every other source, which is read through [`Self::try_get_stream`].
    fn try_get_async_stream(&mut self) -> Option<Result<Box<dyn AsyncObjectStream>, CryptError>> {
        None
    }
}

macro_rules! impl_file_src {
    ($value:ty) => {
        #[cfg(feature = "filesystem")]
        impl ObjectSource for $value {
            fn try_get_stream(&mut self) -> Result<Box<dyn FixedSizedSource>, CryptError> {
                std::fs::File::open(self)
                    .map_err(|err| CryptError::encrypt(err.to_string()))
                    .map(|r| Box::new(r) as Box<dyn FixedSizedSource>)
            }

            fn get_source_name(&self) -> Result<String, CryptError> {
                let name = std::path::Path::new(self);
                name.file_name()
                    .ok_or_else(|| {
                        citadel_io::error!(citadel_io::ErrorCode::SourceFilenameUnavailable)
                    })?
                    .to_str()
                    .map(|r| r.to_string())
                    .ok_or_else(|| {
                        citadel_io::error!(citadel_io::ErrorCode::SourceFilenameUnavailable)
                    })
            }

            fn path(&self) -> Option<PathBuf> {
                let path = std::path::PathBuf::from(self);
                Some(path)
            }
        }
    };
}

impl_file_src!(PathBuf);
impl_file_src!(&'static str);
impl_file_src!(String);

pub struct BytesSource {
    pub inner: Option<Zeroizing<Vec<u8>>>,
}

// The only time this is cloned is for a post-file-transfer hook,
// wherein the delete() function is called. As such, we don't need
// the inner device
impl Clone for BytesSource {
    fn clone(&self) -> Self {
        Self { inner: None }
    }
}

impl ObjectSource for BytesSource {
    fn try_get_stream(&mut self) -> Result<Box<dyn FixedSizedSource>, CryptError> {
        struct VecReader {
            len: usize,
            cursor: std::io::Cursor<Zeroizing<Vec<u8>>>,
        }

        impl std::io::Read for VecReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.cursor.read(buf)
            }
        }

        impl FixedSizedSource for VecReader {
            fn length(&self) -> std::io::Result<u64> {
                Ok(self.len as u64)
            }
        }

        let inner = self
            .inner
            .take()
            .ok_or_else(|| citadel_io::error!(citadel_io::ErrorCode::SourceExhausted))?;
        let len = inner.len();
        let cursor = std::io::Cursor::new(inner);
        Ok(Box::new(VecReader { len, cursor }))
    }

    fn get_source_name(&self) -> Result<String, CryptError> {
        let rand_id = rand::random::<u128>();
        Ok(format!("{rand_id}.bin"))
    }

    fn path(&self) -> Option<PathBuf> {
        None
    }
}

impl<T: Into<Vec<u8>>> From<T> for BytesSource {
    fn from(value: T) -> Self {
        Self {
            inner: Some(value.into().into()),
        }
    }
}

/// As the networking protocol receives ACKs from the packets it gets from the sender, it should call the waker that this function sends through `waker_sender` once
/// it is close to finishing the group (depending on speed).
///
/// `stop`: Should be called when all groups are done transmitting
///
/// `header_inscriber`: the feed order for u64's is first the target_cid, and then the object-ID
///
/// This is ran on a separate thread on the threadpool. Returns the number of bytes and number of groups
#[allow(clippy::too_many_arguments)]
pub fn scramble_encrypt_source<
    S: ObjectSource,
    F: HeaderInscriberFn,
    const N: usize,
    R: Ratchet,
>(
    mut source: S,
    max_group_size: Option<usize>,
    object_id: ObjectId,
    group_sender: GroupChanneler<Result<GroupSenderDevice<N>, CryptError>>,
    stop: Receiver<()>,
    security_level: SecurityLevel,
    ratchet: R,
    revfs_key: Option<RevfsKey>,
    header_size_bytes: usize,
    target_cid: u64,
    group_id: u64,
    transfer_type: TransferType,
    binding: WaveBinding,
    header_inscriber: F,
) -> Result<(ObjectLength, usize, usize), CryptError> {
    if matches!(
        transfer_type,
        TransferType::RemoteEncryptedVirtualFilesystem { .. }
    ) && revfs_key.is_none()
    {
        return Err(citadel_io::error!(
            citadel_io::ErrorCode::RevfsKeyMissing,
            ratchet.get_cid()
        ));
    }
    let path = source.path();
    let opened = match source.try_get_async_stream() {
        Some(stream) => Opened::Async(stream?),
        None => Opened::Blocking(source.try_get_stream()?),
    };
    let object_len = opened
        .length()
        .map_err(|err| CryptError::encrypt(err.to_string()))?;
    log::trace!(target: "citadel", "Object length: {object_len} | Path: {path:?}");
    let max_bytes_per_group = max_group_size.unwrap_or(DEFAULT_BYTES_PER_GROUP);

    if max_bytes_per_group > MAX_BYTES_PER_GROUP {
        return Err(citadel_io::error!(
            citadel_io::ErrorCode::GroupSizeTooLarge,
            MAX_BYTES_PER_GROUP
        ));
    }

    // An empty object is one empty group: the receiver counts groups to know that it has
    // everything, so an object of none would never finish there.
    let group_len = max_bytes_per_group as u64;
    let total_groups = Integer::div_ceil(&object_len, &group_len).max(1) as usize;

    log::trace!(target: "citadel", "Will parallel_scramble_encrypt file object {}, which is {} bytes or {} MB. {} groups total", object_id, object_len, (object_len as f32)/(1024f32*1024f32), total_groups);
    let reader = opened.reader(std::cmp::min(object_len, group_len) as usize);
    let file_scrambler = AsyncCryptScrambler {
        total_groups,
        groups_rendered: 0,
        object_id,
        header_size_bytes,
        target_cid,
        group_id,
        security_level,
        ratchet,
        revfs_key,
        reader,
        transfer_type,
        binding,
        file_len: object_len,
        max_bytes_per_group,
        read_cursor: 0,
        header_inscriber: Arc::new(header_inscriber),
        poll_amt: 0,
        cur_task: None,
    };

    let handle = citadel_io::spawn(async move {
        let res = citadel_io::tokio::select! {
            res0 = stopper(stop) => res0,
            res1 = file_streamer(group_sender.clone(), file_scrambler) => res1
        };

        if let Err(err) = res {
            let _ = group_sender.try_send(Err(err));
        }
    });

    // drop the handle, we will not be using it
    drop(handle);

    Ok((object_length(object_len), total_groups, max_bytes_per_group))
}

async fn stopper(stop: Receiver<()>) -> Result<(), CryptError> {
    stop.await
        .map_err(|err| CryptError::encrypt(err.to_string()))
}

/// Forwards each group to the sender. A group that fails to read or scramble ends the transfer
/// with that error, which the caller forwards, so a failed transfer is never reported as complete.
async fn file_streamer<F: HeaderInscriberFn, const N: usize, Ra: Ratchet>(
    group_sender: GroupChanneler<Result<GroupSenderDevice<N>, CryptError>>,
    mut file_scrambler: AsyncCryptScrambler<F, N, Ra>,
) -> Result<(), CryptError> {
    while let Some(val) = file_scrambler.next().await {
        group_sender
            .send(Ok(val?))
            .await
            .map_err(|err| CryptError::encrypt(err.to_string()))?;
    }

    Ok(())
}

/// A source once opened, before its groups are read.
enum Opened {
    Blocking(Box<dyn FixedSizedSource>),
    Async(Box<dyn AsyncObjectStream>),
}

impl Opened {
    fn length(&self) -> std::io::Result<u64> {
        match self {
            Self::Blocking(source) => source.length(),
            Self::Async(stream) => Ok(stream.length()),
        }
    }

    /// `group_len`: the most bytes any one group reads.
    fn reader(self, group_len: usize) -> GroupReader {
        match self {
            Self::Blocking(source) => GroupReader::Blocking(Arc::new(Mutex::new((
                BufReader::with_capacity(group_len, source),
                vec![0u8; group_len],
            )))),
            Self::Async(stream) => GroupReader::Async(Arc::new(tokio::sync::Mutex::new(stream))),
        }
    }
}

/// A source, and the buffer its groups are read into.
type BlockingSource = (BufReader<Box<dyn FixedSizedSource>>, Vec<u8>);

/// Where each group's bytes come from.
#[derive(Clone)]
enum GroupReader {
    /// Read, into the one buffer every group reuses, on the scrambling task rather than the async
    /// one, so a slow source never blocks the runtime.
    Blocking(Arc<Mutex<BlockingSource>>),
    /// Awaited, then scrambled on the scrambling task.
    Async(Arc<tokio::sync::Mutex<Box<dyn AsyncObjectStream>>>),
}

impl GroupReader {
    /// Reads the next `len` bytes and hands them to `scramble`, off the async task.
    fn next_group<const N: usize>(
        &self,
        len: usize,
        scramble: impl FnOnce(&[u8]) -> Result<GroupSenderDevice<N>, CryptError> + Send + 'static,
    ) -> GroupTask<N> {
        let unreadable = |err: std::io::Error| {
            citadel_io::error!(citadel_io::ErrorCode::ObjectSourceReadFailed, err)
        };
        match self.clone() {
            Self::Blocking(source) => scramble_off_task(move || {
                let mut source = source.lock();
                let (reader, buffer) = &mut *source;
                let bytes = &mut buffer[..len];
                reader.read_exact(bytes).map_err(unreadable)?;
                scramble(bytes)
            }),
            Self::Async(stream) => Box::pin(async move {
                let bytes = match stream.lock().await.next_exact(len).await {
                    Ok(bytes) => bytes,
                    Err(err) => return Ok(Err(unreadable(err))),
                };
                scramble_off_task(move || scramble(&bytes)).await
            }),
        }
    }
}

#[allow(dead_code)]
struct AsyncCryptScrambler<F: HeaderInscriberFn, const N: usize, Ra: Ratchet> {
    reader: GroupReader,
    ratchet: Ra,
    revfs_key: Option<RevfsKey>,
    security_level: SecurityLevel,
    transfer_type: TransferType,
    binding: WaveBinding,
    file_len: u64,
    read_cursor: u64,
    object_id: ObjectId,
    header_size_bytes: usize,
    target_cid: u64,
    group_id: u64,
    total_groups: usize,
    groups_rendered: usize,
    max_bytes_per_group: usize,
    poll_amt: usize,
    header_inscriber: Arc<F>,
    cur_task: Option<GroupTask<N>>,
}

/// One group being scrambled off the async task: on a blocking thread natively, inline on wasm,
/// which has no blocking pool (`tokio::task::spawn_blocking` panics there).
type GroupTask<const N: usize> =
    Pin<Box<dyn Future<Output = Result<Result<GroupSenderDevice<N>, CryptError>, String>> + Send>>;

fn scramble_off_task<const N: usize>(
    work: impl FnOnce() -> Result<GroupSenderDevice<N>, CryptError> + Send + 'static,
) -> GroupTask<N> {
    #[cfg(not(target_family = "wasm"))]
    {
        Box::pin(async move {
            citadel_io::spawn_blocking(work)
                .await
                .map_err(|err| err.to_string())
        })
    }
    #[cfg(target_family = "wasm")]
    {
        Box::pin(citadel_io::spawn_blocking(work))
    }
}

impl<F: HeaderInscriberFn, const N: usize, Ra: Ratchet> AsyncCryptScrambler<F, N, Ra> {
    fn poll_task(
        groups_rendered: &mut usize,
        read_cursor: &mut u64,
        poll_amt: usize,
        cur_task: &mut Option<GroupTask<N>>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<GroupSenderDevice<N>, CryptError>>> {
        let Some(task) = cur_task.as_mut() else {
            return Poll::Ready(None);
        };
        let res = futures::ready!(task.as_mut().poll(cx));
        *cur_task = None;
        match res {
            Ok(Ok(sender)) => {
                *groups_rendered += 1;
                *read_cursor += poll_amt as u64;
                Poll::Ready(Some(Ok(sender)))
            }
            Ok(Err(err)) => {
                log::error!(target: "citadel", "Unable to read or scramble group: {err}");
                Poll::Ready(Some(Err(err)))
            }
            Err(join_err) => Poll::Ready(Some(Err(citadel_io::error!(
                citadel_io::ErrorCode::GroupScrambleFailed,
                join_err
            )))),
        }
    }
}

impl<F: HeaderInscriberFn, const N: usize, Ra: Ratchet> Unpin for AsyncCryptScrambler<F, N, Ra> {}

impl<F: HeaderInscriberFn, const N: usize, Ra: Ratchet> AsyncCryptScrambler<F, N, Ra> {
    fn poll_scramble_next_group(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<GroupSenderDevice<N>, CryptError>>> {
        let Self {
            ratchet,
            revfs_key,
            file_len,
            read_cursor,
            group_id,
            total_groups,
            groups_rendered,
            header_size_bytes,
            target_cid,
            object_id,
            header_inscriber,
            reader,
            security_level,
            max_bytes_per_group,
            cur_task,
            transfer_type,
            binding,
            poll_amt,
            ..
        } = &mut *self;

        if cur_task.is_some() {
            return Self::poll_task(groups_rendered, read_cursor, *poll_amt, cur_task, cx);
        }

        if *groups_rendered < *total_groups {
            let remaining = *file_len - *read_cursor;
            let poll_len = std::cmp::min(remaining, *max_bytes_per_group as u64) as usize;
            let group_id_input = *group_id + (*groups_rendered as u64);
            let header_inscriber = header_inscriber.clone();
            let security_level = *security_level;
            let ratchet = ratchet.clone();
            let revfs_key = revfs_key.clone();
            let group_index = *groups_rendered as u64;
            let header_size_bytes = *header_size_bytes;
            let target_cid = *target_cid;
            let object_id = *object_id;
            let transfer_type = transfer_type.clone();
            let binding = *binding;

            let task = reader.next_group(poll_len, move |bytes| {
                par_scramble_encrypt_group(
                    bytes,
                    security_level,
                    &ratchet,
                    revfs_key
                        .as_ref()
                        .map(|key| RevfsGroupSeal { key, group_index }),
                    header_size_bytes,
                    target_cid,
                    object_id,
                    group_id_input,
                    transfer_type,
                    binding,
                    |a, b, c, d, e| (header_inscriber)(a, b, c, d, e),
                )
            });

            *cur_task = Some(task);
            *poll_amt = poll_len;
            Self::poll_task(groups_rendered, read_cursor, *poll_amt, cur_task, cx)
        } else {
            log::trace!(target: "citadel", "Done rendering all groups!");
            Poll::Ready(None)
        }
    }
}

impl<F: HeaderInscriberFn, const N: usize, Ra: Ratchet> Stream for AsyncCryptScrambler<F, N, Ra> {
    type Item = Result<GroupSenderDevice<N>, CryptError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.poll_scramble_next_group(cx)
    }
}
