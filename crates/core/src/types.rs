use std::fmt;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_LOG_EVENTS: usize = 1024;
pub const MAX_INTENT_BYTES: usize = 131_072;
pub const MAX_DEPTH: usize = 16;
pub const MAX_CONTAINER_ITEMS: usize = 128;
pub const MAX_DECODED_ITEMS: usize = 4_096;
pub const MAX_PARTICIPANTS: usize = 8;
pub const MAX_KEYS_PER_PARTICIPANT: usize = 2;
pub const MAX_OPERATION_BYTES: usize = 1_048_576;
pub const MAX_WITNESSES: usize = 48;
pub const MAX_SUBJECTS: usize = 2;
pub const N0_TOTAL_SUPPLY: u64 = 1_000_000;
pub const N0_SPEND_FEE: u64 = 1;
pub const N0_RECOVERY_BEGIN_FEE: u64 = 2;
pub const N0_RECOVERY_COMPLETE_FEE: u64 = 3;
pub const N0_RECOVERY_DELAY_BLOCKS: u64 = 20;
pub const N0_MAX_HEIGHT_BYTES: u64 = 4_194_304;
pub const N0_MAX_HEIGHT_OPERATIONS: u64 = 64;
pub const N0_MAX_HEIGHT_SIGNATURE_CHECKS: u64 = 1_024;
pub const SIGNING_CONTEXT: &[u8] = b"AEVOTUM/N0/v1";
pub const KEY_POP_CONTEXT: &[u8] = b"AEVOTUM/KEY_POP/v1";

macro_rules! identifier {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 48]);

        impl $name {
            pub const fn from_bytes(bytes: [u8; 48]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; 48] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                for byte in &self.0 {
                    write!(formatter, "{byte:02x}")?;
                }
                Ok(())
            }
        }
    };
}

identifier!(Digest);
identifier!(SubjectId);
identifier!(KeyId);
identifier!(IntentId);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ResourceLimit,
    MalformedEncoding,
    NoncanonicalEncoding,
    UnsupportedVersion,
    UnsupportedOperation,
    WrongDomain,
    UnknownSuite,
    InvalidKeyLength,
    InvalidPolicy,
    DuplicateParticipant,
    DuplicateKey,
    DuplicateWitness,
    InvalidSignatureLength,
}

impl Error {
    pub const fn code(self) -> &'static str {
        match self {
            Self::ResourceLimit => "RESOURCE_LIMIT",
            Self::MalformedEncoding => "MALFORMED_ENCODING",
            Self::NoncanonicalEncoding => "NONCANONICAL_ENCODING",
            Self::UnsupportedVersion => "UNSUPPORTED_VERSION",
            Self::UnsupportedOperation => "UNSUPPORTED_OPERATION",
            Self::WrongDomain => "WRONG_DOMAIN",
            Self::UnknownSuite => "UNKNOWN_SUITE",
            Self::InvalidKeyLength => "INVALID_KEY_LENGTH",
            Self::InvalidPolicy => "INVALID_POLICY",
            Self::DuplicateParticipant => "DUPLICATE_PARTICIPANT",
            Self::DuplicateKey => "DUPLICATE_KEY",
            Self::DuplicateWitness => "DUPLICATE_WITNESS",
            Self::InvalidSignatureLength => "INVALID_SIGNATURE_LENGTH",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum Suite {
    MlDsa65 = 1,
    SlhDsaSha2_192s = 2,
}

impl Suite {
    pub const fn parameters(self) -> crate::registry::SignatureParameters {
        match self {
            Self::MlDsa65 => crate::registry::ML_DSA_65,
            Self::SlhDsaSha2_192s => crate::registry::SLH_DSA_SHA2_192S,
        }
    }

    pub const fn public_key_bytes(self) -> usize {
        self.parameters().public_key_bytes
    }
    pub const fn signature_bytes(self) -> usize {
        self.parameters().signature_bytes
    }
}

impl TryFrom<u64> for Suite {
    type Error = Error;
    fn try_from(value: u64) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::MlDsa65),
            2 => Ok(Self::SlhDsaSha2_192s),
            _ => Err(Error::UnknownSuite),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    Create = 1,
    Spend = 2,
    RecoveryBegin = 3,
    RecoveryComplete = 4,
}

impl TryFrom<u64> for Purpose {
    type Error = Error;
    fn try_from(value: u64) -> Result<Self, Error> {
        match u8::try_from(value).map_err(|_| Error::MalformedEncoding)? {
            1 => Ok(Self::Create),
            2 => Ok(Self::Spend),
            3 => Ok(Self::RecoveryBegin),
            4 => Ok(Self::RecoveryComplete),
            _ => Err(Error::UnsupportedOperation),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum AuthorityPurpose {
    Spend = 1,
    Recovery = 2,
    AgreementSign = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SequenceKind {
    SpendNonce = 1,
    RecoverySeq = 2,
    ActionNonce = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainContext {
    pub chain_id: [u8; 32],
    pub genesis_digest: Digest,
    pub registry_version: u32,
    pub registry_digest: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRequirement {
    pub suite: Suite,
    pub key_id: KeyId,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Participant {
    pub participant_id: [u8; 32],
    pub all_of: Vec<KeyRequirement>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub policy_version: u32,
    pub purpose: AuthorityPurpose,
    pub threshold: u8,
    pub participants: Vec<Participant>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryDescriptor {
    pub recovery_version: u64,
    pub recovery_policy: Policy,
    pub delay_blocks: u64,
    pub registration_salt: [u8; 32],
    /// The only supported target-constraint identifier is 1.
    pub target_constraint: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationRef {
    pub subject_id: SubjectId,
    pub purpose: AuthorityPurpose,
    pub auth_epoch: u64,
    pub sequence_kind: SequenceKind,
    pub sequence: u64,
    pub policy_digest: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Create {
    pub subject_id: SubjectId,
    pub creation_salt: [u8; 32],
    pub payment_policy: Policy,
    pub recovery_descriptor: RecoveryDescriptor,
    pub recovery_commitment: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spend {
    pub from_subject: SubjectId,
    pub to_subject: SubjectId,
    pub asset_id: u32,
    pub amount: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryBegin {
    pub subject_id: SubjectId,
    pub current_recovery_commitment: Digest,
    pub next_payment_policy: Policy,
    pub next_recovery_descriptor: RecoveryDescriptor,
    pub next_recovery_commitment: Digest,
    pub completion_fee: u64,
    pub target_digest: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryComplete {
    pub subject_id: SubjectId,
    pub begin_intent_id: IntentId,
    pub old_auth_epoch: u64,
    pub consumed_recovery_seq: u64,
    pub target_digest: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Create(Box<Create>),
    Spend(Spend),
    RecoveryBegin(Box<RecoveryBegin>),
    RecoveryComplete(RecoveryComplete),
}

impl Payload {
    pub const fn purpose(&self) -> Purpose {
        match self {
            Self::Create(_) => Purpose::Create,
            Self::Spend(_) => Purpose::Spend,
            Self::RecoveryBegin(_) => Purpose::RecoveryBegin,
            Self::RecoveryComplete(_) => Purpose::RecoveryComplete,
        }
    }
}

/// A candidate message. Constructing it conveys no validity or authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    pub protocol_version: u32,
    pub purpose: Purpose,
    pub context: ChainContext,
    pub authorization_refs: Vec<AuthorizationRef>,
    pub valid_from_height: u64,
    pub expires_at_height: u64,
    pub fee_payer: Option<SubjectId>,
    pub exact_fee: u64,
    pub payload: Payload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisConfig {
    pub chain_id: [u8; 32],
    pub bootstrap: Create,
}

/// Data to bind into a proof-of-possession message, not a proof itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPop {
    pub context: ChainContext,
    pub subject_id: SubjectId,
    pub operation_id: Digest,
    pub target_digest: Digest,
    pub target_role: AuthorityPurpose,
    pub participant_id: [u8; 32],
    pub key: KeyRequirement,
}

/// A signature component. Its public key is resolved from the target policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    pub role: AuthorityPurpose,
    pub participant_id: [u8; 32],
    pub suite: Suite,
    pub key_id: KeyId,
    pub signature: Vec<u8>,
}

impl Witness {
    pub fn sort_key(&self) -> (AuthorityPurpose, [u8; 32], Suite, KeyId) {
        (self.role, self.participant_id, self.suite, self.key_id)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WitnessSet {
    pub authorization: Vec<Witness>,
    pub key_pop: Vec<Witness>,
}
