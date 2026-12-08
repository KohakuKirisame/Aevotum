import { catalogs, type Language } from "./locales";
import { errors, reasons } from "./messages";
import { walletErrors } from "./wallet-messages";

type NativeLabel = keyof (typeof catalogs)["en"]["native"];
const hints: Record<string, NativeLabel> = {
    KEY_REQUIRED:"keyRequired", KEY_COUNT:"keyRequired", KEY_LIMIT:"keyMismatch",
    KEY_MISMATCH:"keyMismatch", MEMBER_MISMATCH:"keyMismatch", KEY_FILE_PERMISSIONS:"keyPermissions",
    UNLOCK_FAILED:"unlockFailed", PASSWORD_POLICY:"unlockFailed", DOCUMENT_REQUIRED:"fileRequired",
    REQUEST_REQUIRED:"fileRequired", EVIDENCE_REQUIRED:"fileRequired", REVIEW_REQUIRED:"reviewRequired",
    CONFIRMATION:"enterConfirmation", CONFIRMATION_REQUIRED:"enterConfirmation", CHOOSE_SUBJECT:"chooseSubject",
    INVALID_SUBJECT:"chooseSubject", UNSUPPORTED_PROFILE:"unsupported", WALLET_DRAFT_REQUIRED:"draftRequired",
};

export function custodyError(lang: Language, code: string): string {
    const m = catalogs[lang];
    if (code === "CANCELLED") return m.verify.cancelled;
    const hint = hints[code] ? m.native[hints[code]] : reasons[code] ? m.verify[reasons[code]] :
        errors[code] ? m.verify[errors[code]] : walletErrors[code] ? m.wallet[walletErrors[code]] : "";
    const outputHint = code === "OUTPUT_EXISTS" ? m.verify.exists : code === "INVALID_HEIGHT" ? m.custody.height : hint;
    const safeCode = /^[A-Z0-9_]{1,64}$/.test(code) ? code : "HOST_FAILURE";
    return (outputHint || m.custody.failed) + " · " + safeCode;
}
