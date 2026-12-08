import { catalogs, type Language } from "./locales";
export type { Language } from "./locales";
export type Label = keyof (typeof catalogs)["en"]["verify"];
export type Translate = (key: Label) => string;
export const translator = (lang: Language): Translate => key => catalogs[lang].verify[key];

export const errors: Record<string, Label> = {
    CANCELLED: "cancelled",
    FILE_SCOPE: "fileScope",
    FILE_IO: "fileIo",
    RESOURCE_LIMIT: "limit",
    FILE_EXISTS: "exists",
    EXPORT_IO: "exportIo",
    INVALID_CHECKPOINT: "invalidTrust",
    STALE_REQUEST: "stale",
    BUSY: "busy",
    REQUEST_MISMATCH: "mismatch",
    EVIDENCE_REJECTED: "badEvidence",
};
export const checkNames: Record<string, Label> = {
    format: "format",
    trust_anchor: "trust_anchor",
    genesis: "genesisCheck",
    signatures: "signatures",
    authorization: "authorization",
    replay: "replay",
    completeness: "completeness",
    endpoint: "endpointCheck",
};

export const reasons: Record<string, Label> = {
    ENDPOINT_MISMATCH: "wrongEndpoint",
    INSUFFICIENT_HISTORY: "shortHistory",
    TRUST_ANCHOR_MISMATCH: "wrongAnchor",
    INVALID_ANCHOR: "invalidTrust",
    INVALID_EXPECTATION: "invalidTrust",
    MALFORMED: "malformed",
    LOG_FORMAT: "malformed",
    EVENT_MISMATCH: "badEvent",
    ACCOUNT_FROZEN: "frozenReason",
    RECOVERY_TOO_EARLY: "tooEarly",
    NO_PENDING_RECOVERY: "noPending",
    STALE_EPOCH: "oldEpoch",
    POLICY_UNSATISFIED: "badPolicy",
    SIGNATURE_INVALID: "badSig",
    INSUFFICIENT_BALANCE: "poorBalance",
};
