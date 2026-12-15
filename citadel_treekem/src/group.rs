//! Per-member CGKA state machine: `create` a group, `add_member`/`remove_member`/`commit_update` to
//! produce a `Commit` (+ `Welcome` for an add), and `process_commit`/`join_from_welcome` to follow.
//!
//! The core invariant across all of these: after a commit, **every member derives the same epoch
//! secret**, with forward secrecy + post-compromise security, and the relay never sees a key.

use crate::application::AppCiphertext;
use crate::commit::{Commit, Proposal};
use crate::crypto::{self, Secret, SecretMap};
use crate::keys::KeyPackage;
use crate::path::{apply_update_path, generate_update_path, HpkeCiphertext};
use crate::replay::OpenedFrames;
use crate::schedule::EpochSecrets;
use crate::signing::{leaf_signature_keys, verify_frame, LeafSigningKey, VerifierCache};
use crate::tree::math::{direct_path, leaf_to_node, LeafIndex, NodeIndex};
use crate::tree::node::LeafNode;
use crate::tree::ratchet_tree::RatchetTree;
use crate::welcome::{GroupInfo, Welcome};
use citadel_types::errors::Error;
use std::collections::HashSet;
use zeroize::Zeroize;

/// How many earlier epochs stay readable. A member only seals at an old epoch while Add commits
/// are still in flight to it, so this bounds how many joins may be in flight at once; older epoch
/// secrets are dropped, so a later compromise of this state exposes at most this many epochs.
pub const MAX_READABLE_PAST_EPOCHS: usize = 8;

/// An application message, opened.
#[derive(Debug, PartialEq, Eq)]
pub struct OpenedMessage {
    /// The cid of the leaf that sealed and signed it.
    pub sender_cid: u64,
    pub plaintext: Vec<u8>,
}

/// One member's view of the group.
#[derive(Clone)]
pub struct GroupState {
    /// The (public) ratchet tree.
    pub tree: RatchetTree,
    /// This member's leaf index.
    pub own_leaf: LeafIndex,
    /// Path secrets this member holds: its leaf node + the nodes on its own direct path it has learned.
    pub(crate) own_secrets: SecretMap,
    /// The current epoch counter.
    pub epoch: u64,
    /// The current epoch's derived secrets.
    pub(crate) secrets: EpochSecrets,
    /// Confirmed transcript hash (chains commits; binds the epoch secret to the exact history).
    pub(crate) transcript_hash: [u8; 32],
    /// This member's outgoing message counter within the current epoch (reset each epoch).
    pub(crate) send_generation: u32,
    /// `(epoch, encryption_secret)` of the earlier epochs still readable: those left by membership
    /// commits (adds, removals and leaf replacements) since the last commit that only re-keyed. A member cannot know a
    /// Commit is in flight to it, so it seals at the epoch it holds. A frame of such an epoch is
    /// opened only when its signature verifies under a leaf of the current tree, so a member that
    /// was removed, or a leaf that was replaced, is never read from it.
    pub(crate) readable_past_epochs: Vec<(u64, Secret)>,
    /// This member's leaf signing key (see [`crate::signing`]).
    pub(crate) signing_key: LeafSigningKey,
    /// The senders' verifying keys, decoded once each (see [`crate::signing`]).
    pub(crate) verifiers: VerifierCache,
    /// The frames this member has opened, so none is opened twice.
    pub(crate) opened: OpenedFrames,
    /// This state's incarnation (see [`AppCiphertext::incarnation`]): 0 for a state made here,
    /// drawn afresh by [`Self::import`].
    pub(crate) incarnation: u64,
}

impl GroupState {
    /// Construct a member's state from a shared public tree, its own leaf secret, and a shared genesis
    /// root secret. Used by [`Self::create`] and tests.
    pub fn bootstrap(
        tree: RatchetTree,
        own_leaf: LeafIndex,
        own_leaf_secret: Secret,
        genesis_root_secret: &Secret,
    ) -> Self {
        let transcript_hash = [0u8; 32];
        let secrets = EpochSecrets::genesis(genesis_root_secret, &transcript_hash);
        let mut own_secrets = SecretMap::default();
        own_secrets.insert(leaf_to_node(own_leaf), own_leaf_secret);
        Self {
            tree,
            own_leaf,
            own_secrets,
            epoch: 0,
            secrets,
            transcript_hash,
            send_generation: 0,
            readable_past_epochs: Vec::new(),
            signing_key: leaf_signature_keys(&own_leaf_secret).1,
            verifiers: VerifierCache::default(),
            opened: OpenedFrames::default(),
            incarnation: 0,
        }
    }

    /// Found a new group as the sole member (epoch 0). The founder occupies leaf 0.
    pub fn create(mut founder: LeafNode, founder_leaf_secret: Secret) -> Self {
        founder.leaf_index = 0;
        let tree = RatchetTree::from_leaves(vec![founder]);
        let genesis_root = crypto::derive_path_secret(&founder_leaf_secret);
        Self::bootstrap(tree, 0, founder_leaf_secret, &genesis_root)
    }

    /// The per-epoch application encryption secret (feeds the message ratchet — wired in M3).
    pub fn encryption_secret(&self) -> &Secret {
        &self.secrets.encryption_secret
    }

    /// Re-key this member's direct path with a fresh leaf secret (no membership change), advancing the
    /// epoch. Returns the `Commit` to broadcast.
    pub fn commit_update(&mut self, fresh_leaf_secret: Secret) -> Result<Commit, Error> {
        self.commit_own_path(fresh_leaf_secret, Vec::new())
    }

    /// Replace this member's own leaf, its KEM and signing keys, with ones from a fresh leaf secret,
    /// advancing the epoch. The epoch it leaves stays readable for the other members (an `Update`
    /// proposal), so what they sealed before applying it is not lost. Returns the `Commit` to
    /// broadcast.
    pub fn replace_own_leaf(&mut self, fresh_leaf_secret: Secret) -> Result<Commit, Error> {
        let update = Proposal::Update {
            leaf_index: self.own_leaf,
        };
        self.commit_own_path(fresh_leaf_secret, vec![update])
    }

    fn commit_own_path(
        &mut self,
        fresh_leaf_secret: Secret,
        proposals: Vec<Proposal>,
    ) -> Result<Commit, Error> {
        let mut tree = self.tree.clone();
        let (path, root_secret, own_secrets, signing_key) =
            generate_update_path(&mut tree, self.own_leaf, fresh_leaf_secret)?;
        self.tree = tree;
        self.own_secrets = own_secrets;
        self.signing_key = signing_key;
        let commit = Commit { proposals, path };
        self.advance_epoch(&root_secret, &commit);
        Ok(commit)
    }

    /// Add a new member from their [`KeyPackage`] and commit. Returns the `Commit` (broadcast to existing
    /// members) and the `Welcome` (sent only to the joiner).
    ///
    /// A cid holds at most one leaf. If `key_package`'s cid already has one — a member whose session
    /// ended took its leaf secret with it and is joining again — that stale leaf is removed in the same
    /// commit (`Remove` then `Add`), so there is one epoch change, one ordering for every member, and no
    /// second leaf that `leaf_of_cid` could seal to instead of the live one.
    ///
    /// Everything that can fail, including sealing to the joiner's key, runs on a copy of the tree
    /// before this member's state changes, so a refused key package leaves the group as it was.
    pub fn add_member(
        &mut self,
        key_package: &KeyPackage,
        fresh_leaf_secret: Secret,
    ) -> Result<(Commit, Welcome), Error> {
        let mut tree = self.tree.clone();
        let mut proposals = Vec::with_capacity(2);
        let leaf = key_package.leaf.clone();
        crypto::suite_of(&leaf.kem_public)?;
        if let Some(stale) = tree.leaf_index_of_cid(leaf.cid) {
            if stale == self.own_leaf {
                return Err(Error::generic(
                    "treekem: the committer cannot re-add itself",
                ));
            }
            tree.remove_leaf(stale)?;
            proposals.push(Proposal::Remove { leaf_index: stale });
        }
        let joiner_index = tree.add_leaf(leaf.clone())?;
        // Capture the previous epoch's init secret BEFORE advancing — the joiner needs it for the schedule.
        let prev_init = self.secrets.init_secret;

        let (path, root_secret, own_secrets, signing_key) =
            generate_update_path(&mut tree, self.own_leaf, fresh_leaf_secret)?;

        // The joiner ratchets up from the lowest node where its path meets the committer's re-keyed path.
        let n = tree.num_leaves();
        let committer_path = direct_path(self.own_leaf, n)?;
        let joiner_path: HashSet<NodeIndex> = direct_path(joiner_index, n)?.into_iter().collect();
        let lca = committer_path
            .into_iter()
            .find(|node| joiner_path.contains(node))
            .ok_or_else(|| Error::generic("treekem: no common ancestor for the joiner"))?;
        let lca_secret = *own_secrets
            .get(&lca)
            .ok_or_else(|| Error::generic("treekem: committer is missing the LCA path secret"))?;

        // Seal `lca_secret || prev_init` to the joiner's leaf KEM key.
        let mut payload = Vec::with_capacity(64);
        payload.extend_from_slice(&lca_secret);
        payload.extend_from_slice(&prev_init);
        let (kem_ct, aead_ct) = crypto::hpke_seal(&leaf.kem_public, &payload)?;

        proposals.push(Proposal::Add {
            leaf,
            leaf_index: joiner_index,
        });
        let commit = Commit { proposals, path };
        self.tree = tree;
        self.own_secrets = own_secrets;
        self.signing_key = signing_key;
        self.advance_epoch(&root_secret, &commit);

        let welcome = Welcome {
            group_info: GroupInfo {
                tree: self.tree.clone(),
                epoch: self.epoch,
                transcript_hash: self.transcript_hash,
            },
            joiner_leaf_index: joiner_index,
            lca_node: lca,
            sealed: HpkeCiphertext { kem_ct, aead_ct },
        };
        Ok((commit, welcome))
    }

    /// Remove a member and commit: blank their leaf+path, then re-key the committer's path so the removed
    /// member's keys are dead in the new epoch.
    pub fn remove_member(
        &mut self,
        leaf_index: LeafIndex,
        fresh_leaf_secret: Secret,
    ) -> Result<Commit, Error> {
        let mut tree = self.tree.clone();
        tree.remove_leaf(leaf_index)?;
        let (path, root_secret, own_secrets, signing_key) =
            generate_update_path(&mut tree, self.own_leaf, fresh_leaf_secret)?;
        self.tree = tree;
        self.own_secrets = own_secrets;
        self.signing_key = signing_key;
        let commit = Commit {
            proposals: vec![Proposal::Remove { leaf_index }],
            path,
        };
        self.advance_epoch(&root_secret, &commit);
        Ok(commit)
    }

    /// Apply another member's `Commit`: apply its membership proposals, then its path re-key, advancing
    /// into the same new epoch.
    ///
    /// The commit is applied to a copy of the tree, which replaces this member's tree only once every
    /// proposal and the path have applied, so a commit that is refused leaves the state untouched.
    pub fn process_commit(&mut self, commit: &Commit) -> Result<(), Error> {
        let mut tree = self.tree.clone();
        for proposal in &commit.proposals {
            match proposal {
                Proposal::Add { leaf, leaf_index } => {
                    crypto::suite_of(&leaf.kem_public)?;
                    tree.add_leaf_at(*leaf_index, leaf.clone())?
                }
                Proposal::Remove { leaf_index } => tree.remove_leaf(*leaf_index)?,
                Proposal::Update { leaf_index } if *leaf_index == commit.path.leaf_index => {}
                Proposal::Update { .. } => {
                    return Err(Error::generic(
                        "treekem: an Update replaces only the committer's own leaf",
                    ))
                }
            }
        }
        let (root_secret, learned) = apply_update_path(&mut tree, &commit.path, &self.own_secrets)?;
        self.tree = tree;
        for (&node, &secret) in learned.iter() {
            self.own_secrets.insert(node, secret);
        }
        self.advance_epoch(&root_secret, commit);
        Ok(())
    }

    /// Join a group from a `Welcome`. `own_leaf_secret` is the secret behind the KeyPackage the committer
    /// added — it opens the sealed payload and seeds this member's leaf state.
    pub fn join_from_welcome(welcome: &Welcome, own_leaf_secret: Secret) -> Result<Self, Error> {
        let leaf_index = welcome.joiner_leaf_index;
        let payload = crypto::hpke_open_with_path_secret(
            &own_leaf_secret,
            &welcome.sealed.kem_ct,
            &welcome.sealed.aead_ct,
        )?;
        if payload.len() != 64 {
            return Err(Error::generic("treekem: welcome payload has wrong length"));
        }
        let mut lca_secret: Secret = [0u8; 32];
        lca_secret.copy_from_slice(&payload[..32]);
        let mut prev_init: Secret = [0u8; 32];
        prev_init.copy_from_slice(&payload[32..64]);

        let tree = welcome.group_info.tree.clone();
        tree.validate()?;
        let n = tree.num_leaves();
        let dp = direct_path(leaf_index, n)?;
        let lca_pos = dp
            .iter()
            .position(|&node| node == welcome.lca_node)
            .ok_or_else(|| Error::generic("treekem: LCA not on the joiner's direct path"))?;

        let mut own_secrets = SecretMap::default();
        own_secrets.insert(leaf_to_node(leaf_index), own_leaf_secret);
        let mut cur = lca_secret;
        own_secrets.insert(welcome.lca_node, cur);
        for &node in dp.iter().skip(lca_pos + 1) {
            cur = crypto::derive_path_secret(&cur);
            own_secrets.insert(node, cur);
        }
        let root_secret = cur;

        let secrets = EpochSecrets::derive(
            &root_secret,
            &prev_init,
            &welcome.group_info.transcript_hash,
        );
        Ok(Self {
            tree,
            own_leaf: leaf_index,
            own_secrets,
            epoch: welcome.group_info.epoch,
            secrets,
            transcript_hash: welcome.group_info.transcript_hash,
            send_generation: 0,
            readable_past_epochs: Vec::new(),
            signing_key: leaf_signature_keys(&own_leaf_secret).1,
            verifiers: VerifierCache::default(),
            opened: OpenedFrames::default(),
            incarnation: 0,
        })
    }

    /// Encrypt an application message under the current epoch (E2E; the relay sees only ciphertext).
    pub fn encrypt_message(&mut self, plaintext: &[u8]) -> Result<AppCiphertext, Error> {
        let generation = self.send_generation;
        self.send_generation = self.send_generation.wrapping_add(1);
        crate::application::seal(
            &self.secrets.encryption_secret,
            &self.signing_key,
            self.epoch,
            self.own_leaf,
            self.incarnation,
            generation,
            plaintext,
        )
    }

    /// Open an application message from the current epoch or a still-readable past one (see
    /// `readable_past_epochs`), once: its signature must verify under the leaf it names, and a
    /// message already opened is refused. Any other epoch is an error.
    pub fn decrypt_message(&mut self, message: &AppCiphertext) -> Result<OpenedMessage, Error> {
        let secret = if message.epoch == self.epoch {
            self.secrets.encryption_secret
        } else {
            self.readable_past_epochs
                .iter()
                .find(|(epoch, _)| *epoch == message.epoch)
                .map(|(_, secret)| *secret)
                .ok_or_else(|| {
                    Error::generic(format!(
                        "treekem: application message epoch {} is not readable at epoch {}",
                        message.epoch, self.epoch
                    ))
                })?
        };
        let sender_cid =
            self.verify_sender(message.frame(), &message.ciphertext, &message.signature)?;
        let plaintext = crate::application::open(&secret, message)?;
        self.opened.mark(message.frame());
        Ok(OpenedMessage {
            sender_cid,
            plaintext,
        })
    }

    /// Sign `body`, already encrypted by the caller, as this member's next frame: an
    /// [`AppCiphertext`] whose ciphertext is `body`. Opened with [`Self::open_signed_frame`].
    pub fn sign_frame(&mut self, body: Vec<u8>) -> Result<AppCiphertext, Error> {
        let generation = self.send_generation;
        self.send_generation = self.send_generation.wrapping_add(1);
        let frame = crate::signing::FrameId {
            epoch: self.epoch,
            sender: self.own_leaf,
            incarnation: self.incarnation,
            generation,
        };
        let signature = crate::signing::sign_frame(&self.signing_key, frame, &body)?;
        Ok(AppCiphertext {
            epoch: self.epoch,
            sender: self.own_leaf,
            incarnation: self.incarnation,
            generation,
            ciphertext: body,
            signature,
        })
    }

    /// The sender's cid and the body of a frame made by [`Self::sign_frame`], once: its signature
    /// must verify under the leaf it names, at an epoch this member can read.
    pub fn open_signed_frame(&mut self, frame: AppCiphertext) -> Result<(u64, Vec<u8>), Error> {
        if frame.epoch != self.epoch
            && !self
                .readable_past_epochs
                .iter()
                .any(|(e, _)| *e == frame.epoch)
        {
            return Err(Error::generic("treekem: the frame's epoch is not readable"));
        }
        let cid = self.verify_sender(frame.frame(), &frame.ciphertext, &frame.signature)?;
        self.opened.mark(frame.frame());
        Ok((cid, frame.ciphertext))
    }

    /// The cid of the leaf a frame names, once its signature verifies under that leaf and the frame
    /// has not been opened before.
    pub(crate) fn verify_sender(
        &self,
        frame: crate::signing::FrameId,
        body: &[u8],
        signature: &[u8],
    ) -> Result<u64, Error> {
        let leaf = match self.tree.get(leaf_to_node(frame.sender))? {
            crate::tree::node::Node::Leaf(leaf) => leaf,
            _ => return Err(Error::generic("treekem: the frame names no member")),
        };
        verify_frame(&self.verifiers, &leaf.sig_public, frame, body, signature)?;
        if !self.opened.is_fresh(frame) {
            return Err(Error::generic("treekem: the frame was already opened"));
        }
        Ok(leaf.cid)
    }

    /// Roll the transcript + key schedule forward into the next epoch from a new root secret.
    fn advance_epoch(&mut self, root_secret: &Secret, commit: &Commit) {
        // A pure re-key (no proposals) retires the epoch it leaves; a membership change or a leaf
        // replacement keeps it readable for the members still in the tree.
        let membership_change = !commit.proposals.is_empty();
        if membership_change {
            if self.readable_past_epochs.len() == MAX_READABLE_PAST_EPOCHS {
                self.readable_past_epochs.remove(0).1.zeroize();
            }
            self.readable_past_epochs
                .push((self.epoch, self.secrets.encryption_secret));
        } else {
            self.forget_past_epochs();
        }
        let readable: Vec<u64> = self.readable_past_epochs.iter().map(|(e, _)| *e).collect();
        self.opened
            .retain_epochs(|epoch| epoch == self.epoch || readable.contains(&epoch));
        self.transcript_hash = next_transcript(&self.transcript_hash, commit);
        let prev_init = self.secrets.init_secret;
        self.secrets = EpochSecrets::derive(root_secret, &prev_init, &self.transcript_hash);
        self.epoch += 1;
        self.send_generation = 0;
    }
}

impl GroupState {
    fn forget_past_epochs(&mut self) {
        for (_, secret) in self.readable_past_epochs.iter_mut() {
            secret.zeroize();
        }
        self.readable_past_epochs.clear();
    }
}

impl Drop for GroupState {
    fn drop(&mut self) {
        self.forget_past_epochs();
    }
}

/// Chain the transcript hash over an applied commit so every member's epoch secret is bound to the exact
/// same commit history (a divergent commit yields a divergent epoch secret).
fn next_transcript(prev: &[u8; 32], commit: &Commit) -> [u8; 32] {
    let serialized = bincode::serialize(commit).unwrap_or_default();
    let mut hasher = blake3::Hasher::new_derive_key("citadel-treekem-transcript-v1");
    hasher.update(prev);
    hasher.update(&serialized);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member_leaf(cid: u64, secret: &Secret) -> LeafNode {
        KeyPackage::generate(cid, secret).unwrap().leaf
    }

    /// Build `n` members sharing one public tree, each holding its own leaf secret, all at the same
    /// genesis epoch (exercises the `commit_update`/`process_commit` core without Add/Welcome).
    fn make_group(n: u32) -> Vec<GroupState> {
        let genesis_root = [42u8; 32];
        let leaf_secrets: Vec<Secret> = (0..n).map(|i| [i as u8 + 1; 32]).collect();
        let leaves: Vec<LeafNode> = leaf_secrets
            .iter()
            .enumerate()
            .map(|(i, ps)| member_leaf(i as u64 + 100, ps))
            .collect();
        let tree = RatchetTree::from_leaves(leaves);
        (0..n)
            .map(|i| {
                GroupState::bootstrap(tree.clone(), i, leaf_secrets[i as usize], &genesis_root)
            })
            .collect()
    }

    #[test]
    fn all_members_derive_same_epoch_secret_after_commit() {
        for n in [2u32, 3, 4, 5, 7, 8] {
            let mut members = make_group(n);
            let commit = members[0].commit_update([0xAB; 32]).unwrap();
            for m in members.iter_mut().skip(1) {
                m.process_commit(&commit).unwrap();
            }
            let secret0 = *members[0].encryption_secret();
            for (i, m) in members.iter().enumerate() {
                assert_eq!(m.epoch, 1, "n={n} member {i}: epoch");
                assert_eq!(
                    m.encryption_secret(),
                    &secret0,
                    "n={n} member {i}: epoch secret"
                );
            }
        }
    }

    #[test]
    fn forward_secrecy_and_pcs_across_two_commits() {
        let mut members = make_group(4);
        let c1 = members[0].commit_update([1u8; 32]).unwrap();
        for m in members.iter_mut().skip(1) {
            m.process_commit(&c1).unwrap();
        }
        let epoch1 = *members[0].encryption_secret();

        let c2 = members[2].commit_update([2u8; 32]).unwrap();
        members[0].process_commit(&c2).unwrap();
        members[1].process_commit(&c2).unwrap();
        members[3].process_commit(&c2).unwrap();
        let epoch2 = *members[0].encryption_secret();

        assert_ne!(epoch1, epoch2, "consecutive epochs distinct (FS)");
        for m in &members {
            assert_eq!(m.epoch, 2);
            assert_eq!(m.encryption_secret(), &epoch2);
        }
    }

    #[test]
    fn full_lifecycle_create_add_add_remove() {
        // A founds the group.
        let a_secret = [11u8; 32];
        let mut a = GroupState::create(member_leaf(1, &a_secret), a_secret);

        // B joins via Add + Welcome.
        let b_secret = [22u8; 32];
        let kp_b = KeyPackage::generate(2, &b_secret).unwrap();
        let (commit_b, welcome_b) = a.add_member(&kp_b, [0xA1; 32]).unwrap();
        let mut b = GroupState::join_from_welcome(&welcome_b, b_secret).unwrap();
        let _ = commit_b; // (no other existing members to process it yet)
        assert_eq!(a.epoch, 1);
        assert_eq!(b.epoch, 1);
        assert_eq!(
            a.encryption_secret(),
            b.encryption_secret(),
            "founder and first joiner agree",
        );

        // C joins. Existing member B processes the commit; C bootstraps from the Welcome.
        let c_secret = [33u8; 32];
        let kp_c = KeyPackage::generate(3, &c_secret).unwrap();
        let (commit_c, welcome_c) = a.add_member(&kp_c, [0xA2; 32]).unwrap();
        b.process_commit(&commit_c).unwrap();
        let mut c = GroupState::join_from_welcome(&welcome_c, c_secret).unwrap();
        assert_eq!(a.epoch, 2);
        assert_eq!(b.epoch, 2);
        assert_eq!(c.epoch, 2);
        let secret2 = *a.encryption_secret();
        assert_eq!(b.encryption_secret(), &secret2, "B agrees at epoch 2");
        assert_eq!(c.encryption_secret(), &secret2, "C agrees at epoch 2");

        // A removes B. C follows; A and C agree, and the removed B can no longer follow into the epoch.
        let b_leaf = b.own_leaf;
        let mut b_after = b.clone();
        let commit_r = a.remove_member(b_leaf, [0xA3; 32]).unwrap();
        c.process_commit(&commit_r).unwrap();
        assert_eq!(a.epoch, 3);
        assert_eq!(c.epoch, 3);
        assert_eq!(
            a.encryption_secret(),
            c.encryption_secret(),
            "A and C agree at epoch 3 after removing B",
        );
        // B's leaf+path were blanked in the commit; B cannot recover the new path secret.
        assert!(
            b_after.process_commit(&commit_r).is_err()
                || b_after.encryption_secret() != a.encryption_secret(),
            "a removed member must not reach the post-removal epoch secret",
        );
    }

    /// A member that lost its state (its session ended) publishes a fresh KeyPackage under the same
    /// cid. Re-adding it must replace its stale leaf in one commit: the other members follow that single
    /// commit, everyone lands on one epoch secret, the cid has exactly one leaf, and the lost state
    /// cannot follow into the new epoch.
    #[test]
    fn re_adding_a_cid_replaces_its_stale_leaf_in_one_commit() {
        let a_secret = [11u8; 32];
        let mut a = GroupState::create(member_leaf(1, &a_secret), a_secret);
        let (b_secret, c_secret) = ([22u8; 32], [33u8; 32]);
        let (_, welcome_b) = a
            .add_member(&KeyPackage::generate(2, &b_secret).unwrap(), [0xA1; 32])
            .unwrap();
        let mut b_lost = GroupState::join_from_welcome(&welcome_b, b_secret).unwrap();
        let (commit_c, welcome_c) = a
            .add_member(&KeyPackage::generate(3, &c_secret).unwrap(), [0xA2; 32])
            .unwrap();
        b_lost.process_commit(&commit_c).unwrap();
        let mut c = GroupState::join_from_welcome(&welcome_c, c_secret).unwrap();

        // B comes back with a fresh leaf secret under the same cid.
        let b2_secret = [44u8; 32];
        let (commit_b2, welcome_b2) = a
            .add_member(&KeyPackage::generate(2, &b2_secret).unwrap(), [0xA3; 32])
            .unwrap();
        assert_eq!(
            commit_b2.proposals.len(),
            2,
            "the stale leaf's removal travels in the same commit as the add"
        );
        c.process_commit(&commit_b2).unwrap();
        let mut b2 = GroupState::join_from_welcome(&welcome_b2, b2_secret).unwrap();

        assert_eq!(a.epoch, 3);
        assert_eq!(c.epoch, 3);
        assert_eq!(b2.epoch, 3);
        assert_eq!(c.encryption_secret(), a.encryption_secret());
        assert_eq!(b2.encryption_secret(), a.encryption_secret());
        let leaves_for_b = (0..a.tree.num_leaves())
            .filter(|&i| matches!(a.tree.get(leaf_to_node(i)), Ok(crate::tree::node::Node::Leaf(l)) if l.cid == 2))
            .count();
        assert_eq!(leaves_for_b, 1, "a cid must hold exactly one leaf");
        assert_eq!(
            c.tree, a.tree,
            "every member's tree agrees after the replacement"
        );

        let ct = a.encrypt_message(b"after the rejoin").unwrap();
        assert_eq!(
            b2.decrypt_message(&ct).unwrap().plaintext,
            b"after the rejoin"
        );
        assert_eq!(
            c.decrypt_message(&ct).unwrap().plaintext,
            b"after the rejoin"
        );
        assert!(
            b_lost.process_commit(&commit_b2).is_err()
                || b_lost.encryption_secret() != a.encryption_secret(),
            "the lost state must not reach the epoch that replaced it",
        );

        // The committer's own cid is never re-added over itself.
        assert!(a
            .add_member(&KeyPackage::generate(1, &[55u8; 32]).unwrap(), [0xA4; 32])
            .is_err());
    }

    /// A message sealed at the epoch before an Add stays readable after it, until a Remove: the
    /// Only the most recent `MAX_READABLE_PAST_EPOCHS` earlier epochs stay readable, however many
    /// members join without a removal.
    #[test]
    fn only_the_most_recent_past_epochs_stay_readable() {
        let a_secret = [11u8; 32];
        let mut a = GroupState::create(member_leaf(1, &a_secret), a_secret);
        let b_secret = [22u8; 32];
        let (_, welcome_b) = a
            .add_member(&KeyPackage::generate(2, &b_secret).unwrap(), [0xA1; 32])
            .unwrap();
        let mut b = GroupState::join_from_welcome(&welcome_b, b_secret).unwrap();

        let mut sealed = Vec::new();
        for n in 0..=MAX_READABLE_PAST_EPOCHS {
            sealed.push(
                b.encrypt_message(format!("at epoch {}", b.epoch).as_bytes())
                    .unwrap(),
            );
            let joiner = [40 + n as u8; 32];
            let (commit, _) = a
                .add_member(
                    &KeyPackage::generate(3 + n as u64, &joiner).unwrap(),
                    [0xB0 + n as u8; 32],
                )
                .unwrap();
            b.process_commit(&commit).unwrap();
        }
        assert!(
            a.decrypt_message(&sealed[0]).is_err(),
            "the oldest epoch fell out of the window"
        );
        for message in &sealed[1..] {
            assert!(
                a.decrypt_message(message).is_ok(),
                "a recent epoch stays readable"
            );
        }
    }

    /// The epoch before a join stays readable to the members, never to the joiner; a removal keeps
    /// readable what the remaining members sealed, never what the removed member did.
    #[test]
    fn earlier_epochs_stay_readable_only_for_members_still_in_the_tree() {
        let a_secret = [11u8; 32];
        let mut a = GroupState::create(member_leaf(1, &a_secret), a_secret);
        let b_secret = [22u8; 32];
        let (_, welcome_b) = a
            .add_member(&KeyPackage::generate(2, &b_secret).unwrap(), [0xA1; 32])
            .unwrap();
        let mut b = GroupState::join_from_welcome(&welcome_b, b_secret).unwrap();

        let before_add = b.encrypt_message(b"before C joined").unwrap();
        let c_secret = [33u8; 32];
        let (commit_c, welcome_c) = a
            .add_member(&KeyPackage::generate(3, &c_secret).unwrap(), [0xA2; 32])
            .unwrap();
        let mut c = GroupState::join_from_welcome(&welcome_c, c_secret).unwrap();
        assert_eq!(
            a.decrypt_message(&before_add).unwrap().plaintext,
            b"before C joined"
        );
        assert!(
            c.decrypt_message(&before_add).is_err(),
            "a joiner cannot read an epoch before its own"
        );

        b.process_commit(&commit_c).unwrap();
        let before_removal = b.encrypt_message(b"before C was removed").unwrap();
        let from_c = c.encrypt_message(b"sent by C").unwrap();
        let _ = a.remove_member(c.own_leaf, [0xA3; 32]).unwrap();
        assert_eq!(
            a.decrypt_message(&before_removal).unwrap().plaintext,
            b"before C was removed"
        );
        assert!(
            a.decrypt_message(&from_c).is_err(),
            "the removed member was read at an epoch it held"
        );
    }

    #[test]
    fn application_messages_are_e2e_within_an_epoch() {
        // Get a 4-member group to a shared epoch 1.
        let mut members = make_group(4);
        let commit = members[0].commit_update([0x5A; 32]).unwrap();
        for m in members.iter_mut().skip(1) {
            m.process_commit(&commit).unwrap();
        }

        // Member 1 sends; everyone (incl. the sender) decrypts to the same plaintext.
        let plaintext = b"fire mission: grid 1234 5678, danger close";
        let ct = members[1].encrypt_message(plaintext).unwrap();
        for (i, m) in members.iter_mut().enumerate() {
            let got = m.decrypt_message(&ct).unwrap().plaintext;
            assert_eq!(got, plaintext, "member {i} must decrypt the group message");
        }

        // Two messages from the same sender use distinct generations (distinct keys).
        let ct_b = members[1].encrypt_message(b"second message").unwrap();
        assert_ne!(ct.generation, ct_b.generation);
        assert_eq!(
            members[2].decrypt_message(&ct_b).unwrap().plaintext,
            b"second message"
        );

        // The relay (no epoch secret) cannot decrypt: a state with a different epoch secret fails.
        let mut outsider = make_group(4);
        assert!(
            outsider[0].decrypt_message(&ct).is_err(),
            "a party without this epoch's secret cannot decrypt (server is blind)",
        );

        // A message from a past epoch does not decrypt at a later epoch (forward secrecy across epochs).
        let commit2 = members[0].commit_update([0x6B; 32]).unwrap();
        for m in members.iter_mut().skip(1) {
            m.process_commit(&commit2).unwrap();
        }
        assert!(
            members[2].decrypt_message(&ct).is_err(),
            "epoch-1 ciphertext must not decrypt under epoch 2",
        );
    }
}
