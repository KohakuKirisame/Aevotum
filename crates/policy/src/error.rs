use std::fmt;
macro_rules! errors {
    ($($name:ident => ($stage:literal, $code:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Error { $($name),+ }
        impl Error {
            pub const fn stage(self) -> &'static str { match self { $(Self::$name => $stage),+ } }
            pub const fn code(self) -> &'static str { match self { $(Self::$name => $code),+ } }
        }
    };
}
errors! {
    ResourceLimit => ("limits", "RESOURCE_LIMIT"),
    MalformedEncoding => ("decode", "MALFORMED_ENCODING"),
    NoncanonicalEncoding => ("decode", "NONCANONICAL_ENCODING"),
    UnsupportedOperation => ("envelope", "UNSUPPORTED_OPERATION"),
    WrongDomain => ("envelope", "WRONG_DOMAIN"),
    WrongContext => ("envelope", "WRONG_CONTEXT"),
    RegistryMismatch => ("envelope", "REGISTRY_MISMATCH"),
    InvalidValidityRange => ("envelope", "INVALID_VALIDITY_RANGE"),
    SubjectExists => ("state", "SUBJECT_EXISTS"),
    UnknownSubject => ("state", "UNKNOWN_SUBJECT"),
    InvalidState => ("state", "INVALID_STATE"),
    AuthorizationRefMismatch => ("state", "AUTHORIZATION_REF_MISMATCH"),
    AccountFrozen => ("state", "ACCOUNT_FROZEN"),
    AlreadyPending => ("state", "ALREADY_PENDING"),
    StaleEpoch => ("state", "STALE_EPOCH"),
    NotYetValid => ("state", "NOT_YET_VALID"),
    Expired => ("state", "EXPIRED"),
    ReplayedNonce => ("state", "REPLAYED_NONCE"),
    NonceMismatch => ("state", "NONCE_MISMATCH"),
    PolicyDigestMismatch => ("state", "POLICY_DIGEST_MISMATCH"),
    RecoveryCommitmentMismatch => ("state", "RECOVERY_COMMITMENT_MISMATCH"),
    RecoveryTargetMismatch => ("state", "RECOVERY_TARGET_MISMATCH"),
    InvalidAsset => ("accounting", "INVALID_ASSET"),
    InvalidAmount => ("accounting", "INVALID_AMOUNT"),
    FeeMismatch => ("accounting", "FEE_MISMATCH"),
    ArithmeticOverflow => ("accounting", "ARITHMETIC_OVERFLOW"),
    UnknownSuite => ("structure", "UNKNOWN_SUITE"),
    InvalidPolicy => ("structure", "INVALID_POLICY"),
    DuplicateParticipant => ("structure", "DUPLICATE_PARTICIPANT"),
    DuplicateKey => ("structure", "DUPLICATE_KEY"),
    KeyReuse => ("structure", "KEY_REUSE"),
    KeyIdMismatch => ("structure", "KEY_ID_MISMATCH"),
    SubjectIdMismatch => ("structure", "SUBJECT_ID_MISMATCH"),
    DuplicateWitness => ("structure", "DUPLICATE_WITNESS"),
    UnexpectedWitness => ("structure", "UNEXPECTED_WITNESS"),
    InvalidKeyLength => ("structure", "INVALID_KEY_LENGTH"),
    InvalidSignatureLength => ("structure", "INVALID_SIGNATURE_LENGTH"),
    PolicyUnsatisfied => ("authorization", "POLICY_UNSATISFIED"),
    SignatureInvalid => ("authorization", "SIGNATURE_INVALID"),
    InvalidPop => ("authorization", "INVALID_POP"),
    ProviderFailure => ("authorization", "PROVIDER_FAILURE"),
}
impl From<aevotum_core::Error> for Error {
    fn from(error: aevotum_core::Error) -> Self {
        use aevotum_core::Error as C;
        match error {
            C::ResourceLimit => Self::ResourceLimit,
            C::MalformedEncoding => Self::MalformedEncoding,
            C::NoncanonicalEncoding => Self::NoncanonicalEncoding,
            C::UnsupportedVersion | C::InvalidPolicy => Self::InvalidPolicy,
            C::UnsupportedOperation => Self::UnsupportedOperation,
            C::WrongDomain => Self::WrongDomain,
            C::UnknownSuite => Self::UnknownSuite,
            C::InvalidKeyLength => Self::InvalidKeyLength,
            C::DuplicateParticipant => Self::DuplicateParticipant,
            C::DuplicateKey => Self::DuplicateKey,
            C::DuplicateWitness => Self::DuplicateWitness,
            C::InvalidSignatureLength => Self::InvalidSignatureLength,
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.stage(), self.code())
    }
}
impl std::error::Error for Error {}
