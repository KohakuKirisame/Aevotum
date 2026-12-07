//! One authenticated, encrypted seed per key, role, member and epoch.
use crate::{Error, Result, core::*, wire::Reader};
use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit};
use aevotum_sdk::signing::{self, SecretKey};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"AEVOTUM/KEYSTORE/v1\n";
const ALGORITHMS: [u8; 3] = [1, 0x13, 1]; // Argon2id v19, AES-256-GCM
const HEADER: usize = MAGIC.len() + 3 + 12 + 16 + 12 + 32 + 48 + 48 + 1 + 8 + 32 + 2 + 48;
const TAG: usize = 16;
pub const MAX_KEYFILE_BYTES: usize = HEADER + 72 + TAG;
pub const MAX_PASSWORD_BYTES: usize = 1024;
pub const MIN_NEW_PASSWORD_BYTES: usize = 12;

pub(crate) fn validate_password(bytes: &[u8], minimum: usize) -> Result<()> {
    if !(minimum..=MAX_PASSWORD_BYTES).contains(&bytes.len())
        || std::str::from_utf8(bytes).is_err()
        || bytes.iter().any(u8::is_ascii_control)
    {
        return Err(Error::Password);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}
impl Cost {
    pub const DEFAULT: Self = Self {
        memory_kib: 65536,
        passes: 3,
        lanes: 4,
    };
    pub(crate) fn params(self) -> Result<Params> {
        if !(32768..=131072).contains(&self.memory_kib)
            || !(2..=6).contains(&self.passes)
            || !(1..=4).contains(&self.lanes)
            || u64::from(self.memory_kib) * u64::from(self.passes) > 393216
            || !self.memory_kib.is_multiple_of(4 * self.lanes)
        {
            return Err(Error::KdfLimit);
        }
        Params::new(self.memory_kib, self.passes, self.lanes, Some(32)).map_err(|_| Error::KdfLimit)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub chain_id: [u8; 32],
    pub genesis: Digest,
    pub subject: SubjectId,
    pub role: AuthorityPurpose,
    pub epoch: u64,
    pub participant: [u8; 32],
}

/// Owns the provider key and its metadata. No secret serialization or Debug.
pub struct BoundKey {
    binding: Binding,
    key: SecretKey,
    id: KeyId,
}
impl BoundKey {
    pub fn new(binding: Binding, key: SecretKey) -> Result<Self> {
        if binding.role == AuthorityPurpose::AgreementSign && !cfg!(feature = "agreements") {
            return Err(Error::Unsupported);
        }
        let id = key_id(key.suite(), &key.public_key()).map_err(|_| Error::KeyMismatch)?;
        Ok(Self { binding, key, id })
    }
    pub fn generate(binding: Binding, suite: Suite) -> Result<Self> {
        let key = SecretKey::generate(suite, &mut getrandom::SysRng).map_err(|_| Error::Entropy)?;
        Self::new(binding, key)
    }
    pub fn binding(&self) -> Binding {
        self.binding
    }
    pub fn id(&self) -> KeyId {
        self.id
    }
    pub fn suite(&self) -> Suite {
        self.key.suite()
    }
    pub fn public_key(&self) -> Vec<u8> {
        self.key.public_key()
    }
    pub(crate) fn sign(&self, intent: &CanonicalIntent) -> Result<Vec<u8>> {
        self.key
            .sign_with_rng(intent.as_bytes(), SIGNING_CONTEXT, &mut getrandom::SysRng)
            .map_err(|_| Error::Proofs)
    }

    #[cfg(feature = "agreements")]
    pub(crate) fn sign_agreement(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        self.key
            .sign_with_rng(message, context, &mut getrandom::SysRng)
            .map_err(|_| Error::Proofs)
    }

    pub(crate) fn prove(&self, message: &KeyPop) -> Result<Vec<u8>> {
        self.key
            .sign_key_pop_deterministic(message)
            .map_err(|_| Error::Proofs)
    }

    /// Fresh salt and nonce for every backup or rewrap, including the same key.
    pub fn seal(&self, password: &[u8]) -> Result<Vec<u8>> {
        self.seal_with_cost(password, Cost::DEFAULT)
    }
    pub fn seal_with_cost(&self, password: &[u8], cost: Cost) -> Result<Vec<u8>> {
        validate_password(password, MIN_NEW_PASSWORD_BYTES)?;
        let params = cost.params()?;
        let mut salt = [0; 16];
        let mut nonce = [0; 12];
        getrandom::fill(&mut salt).map_err(|_| Error::Entropy)?;
        getrandom::fill(&mut nonce).map_err(|_| Error::Entropy)?;
        let mut out = Vec::with_capacity(MAX_KEYFILE_BYTES);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&ALGORITHMS);
        for n in [cost.memory_kib, cost.passes, cost.lanes] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&self.binding.chain_id);
        out.extend_from_slice(self.binding.genesis.as_bytes());
        out.extend_from_slice(self.binding.subject.as_bytes());
        out.push(self.binding.role as u8);
        out.extend_from_slice(&self.binding.epoch.to_be_bytes());
        out.extend_from_slice(&self.binding.participant);
        out.extend_from_slice(&(self.suite() as u16).to_be_bytes());
        out.extend_from_slice(self.id.as_bytes());
        let seed = self.key.export_seed();
        let mut buffer = Zeroizing::new(seed.as_bytes().to_vec());
        let cipher = cipher(password, &salt, params)?;
        let tag = cipher
            .encrypt_inout_detached((&nonce).into(), &out, buffer.as_mut_slice().into())
            .map_err(|_| Error::Unlock)?;
        out.extend_from_slice(&buffer);
        out.extend_from_slice(&tag);
        Ok(out)
    }
}

pub(crate) fn cipher(password: &[u8], salt: &[u8; 16], params: Params) -> Result<Aes256Gcm> {
    let count = params.block_count();
    let mut memory = Zeroizing::new(Vec::<Block>::new());
    memory.try_reserve_exact(count).map_err(|_| Error::Limit)?;
    memory.resize(count, Block::default());
    let mut derived = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, derived.as_mut(), memory.as_mut_slice())
        .map_err(|_| Error::Unlock)?;
    Aes256Gcm::new_from_slice(derived.as_ref()).map_err(|_| Error::Unlock)
}

/// Parsed, still-untrusted header. Only unlock authenticates it and returns a key.
pub struct LockedKey<'a> {
    header: &'a [u8],
    ciphertext: &'a [u8],
    tag: [u8; TAG],
    salt: [u8; 16],
    nonce: [u8; 12],
    cost: Cost,
    binding: Binding,
    suite: Suite,
    id: KeyId,
}
impl<'a> LockedKey<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() > MAX_KEYFILE_BYTES {
            return Err(Error::Limit);
        }
        let mut r = Reader(data);
        r.magic(MAGIC)?;
        if r.fixed::<3>()? != ALGORITHMS {
            return Err(Error::Unsupported);
        }
        let cost = Cost {
            memory_kib: u32::from_be_bytes(r.fixed()?),
            passes: u32::from_be_bytes(r.fixed()?),
            lanes: u32::from_be_bytes(r.fixed()?),
        };
        cost.params()?; // No KDF, password prompt or variable allocation before this limit.
        let salt = r.fixed()?;
        let nonce = r.fixed()?;
        let chain_id = r.fixed()?;
        let genesis = Digest::from_bytes(r.fixed()?);
        let subject = SubjectId::from_bytes(r.fixed()?);
        let role = match r.fixed::<1>()?[0] {
            1 => AuthorityPurpose::Spend,
            2 => AuthorityPurpose::Recovery,
            #[cfg(feature = "agreements")]
            3 => AuthorityPurpose::AgreementSign,
            _ => return Err(Error::Unsupported),
        };
        let epoch = u64::from_be_bytes(r.fixed()?);
        let participant = r.fixed()?;
        let suite = Suite::try_from(u64::from(u16::from_be_bytes(r.fixed()?)))
            .map_err(|_| Error::Unsupported)?;
        let id = KeyId::from_bytes(r.fixed()?);
        let ciphertext = r.take(signing::seed_bytes(suite))?;
        let tag = r.fixed()?;
        r.end()?;
        Ok(Self {
            header: &data[..HEADER],
            ciphertext,
            tag,
            salt,
            nonce,
            cost,
            binding: Binding {
                chain_id,
                genesis,
                subject,
                role,
                epoch,
                participant,
            },
            suite,
            id,
        })
    }
    pub fn unlock(&self, password: &[u8]) -> Result<BoundKey> {
        validate_password(password, 1)?;
        let cipher = cipher(password, &self.salt, self.cost.params()?)?;
        let mut seed = Zeroizing::new(self.ciphertext.to_vec());
        cipher
            .decrypt_inout_detached(
                (&self.nonce).into(),
                self.header,
                seed.as_mut_slice().into(),
                (&self.tag).into(),
            )
            .map_err(|_| Error::Unlock)?;
        let key = SecretKey::from_seed(self.suite, &seed).map_err(|_| Error::Unlock)?;
        let bound = BoundKey::new(self.binding, key)?;
        if bound.id != self.id {
            return Err(Error::KeyMismatch);
        }
        Ok(bound)
    }
}

#[cfg(test)]
mod tests;
