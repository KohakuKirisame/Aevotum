import { catalogs, type Language } from "./locales";

export type WalletLabel = keyof (typeof catalogs)["en"]["wallet"];
export const walletTranslator = (lang: Language) => (key: WalletLabel) => catalogs[lang].wallet[key];

export const walletErrors: Record<string, WalletLabel> = {
    ADDRESS_BOOK_CONFLICT: "bookConflict", ADDRESS_BOOK_INVALID: "bookInvalid", ADDRESS_BOOK_LIMIT: "bookLimit",
    ADDRESS_BOOK_IO: "bookIO", ADDRESS_BOOK_BUSY: "working", ADDRESS_BOOK_VERSION: "bookVersion",
    CANCELLED: "cancelled",
    INVALID_CHECKPOINT: "invalidPin",
    WALLET_PIN_REQUIRED: "invalidPin",
    WALLET_NETWORK_MISMATCH: "invalidPin",
    WALLET_PROOF_REJECTED: "invalidProof",
    WALLET_ACCOUNT_REQUIRED: "missingAccount",
    WALLET_POLICY_REQUIRED: "missingPolicy",
    WALLET_AMOUNT: "invalidAmount",
    WALLET_EXPIRY: "invalidExpiry",
    WALLET_FROZEN: "frozen",
    WALLET_BALANCE: "funds",
    WALLET_WATCH_LIMIT: "tooMany",
};
