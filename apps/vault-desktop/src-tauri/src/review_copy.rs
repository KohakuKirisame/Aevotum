//! Annotate display labels in the trusted native review. Protocol and document
//! values remain literal. Unknown lines remain visible in their original form.
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum Part {
    Label { label: &'static str },
    Text(String),
}
pub(crate) type Lines = Vec<Vec<Part>>;
fn label(key: &'static str) -> Part {
    Part::Label { label: key }
}
fn text(s: &str) -> Part {
    Part::Text(s.to_owned())
}
fn field(k: &'static str, value: &str) -> Vec<Part> {
    vec![label(k), text(" "), text(value)]
}

const LABELS: &[(&str, &str)] = &[
    ("Document text (quoted)", "review.documentText"),
    ("File SHA3-384", "review.fileHash"),
    ("Current recovery fingerprint", "verify.recoveryPrint"),
    ("Current member threshold", "verify.threshold"),
    ("Validity (local heights)", "review.validHeights"),
    ("Exact fee (native units)", "verify.fee"),
    ("Next recovery fingerprint", "verify.newRecovery"),
    ("Next recovery version", "review.recoveryVersion"),
    ("Next recovery threshold", "wallet.recoveryMembers"),
    ("Next payment policy", "verify.newPay"),
    ("Wait (local heights)", "verify.delay"),
    ("Reserved completion fee", "verify.reserved"),
    ("Target proofs checked", "review.targetProofs"),
    ("Verified endpoint", "verify.end"),
    ("Trusted genesis", "verify.genesis"),
    ("Chain ID", "verify.chain"),
    ("Current epoch", "verify.epoch"),
    ("Current policy", "verify.policy"),
    ("Target digest", "verify.targetDigest"),
    ("Next epoch", "verify.nextEpoch"),
    ("Recovery sequence", "verify.recoverySeq"),
    ("Spend nonce", "verify.nonce"),
    ("Action nonce", "review.actionNonce"),
    ("Fee payer", "verify.payer"),
    ("Intent ID", "verify.intent"),
    ("Purpose", "verify.purpose"),
    ("Subject", "verify.subject"),
    ("Recipient", "verify.recipient"),
    ("Amount", "verify.amount"),
    ("Network", "wallet.networkName"),
    ("Chain", "verify.chain"),
    ("Genesis", "verify.genesis"),
    ("Pinned header", "review.pinnedHeader"),
    ("AppHash", "wallet.appHash"),
    ("Proven state height", "wallet.height"),
    ("sender balance", "wallet.balance"),
    ("From", "wallet.sender"),
    ("To", "wallet.recipient"),
    ("fee", "verify.fee"),
    ("total", "review.total"),
    ("Payment epoch", "verify.epoch"),
    ("nonce", "verify.nonce"),
    ("policy", "verify.policy"),
    ("Threshold", "verify.threshold"),
    ("Valid heights", "review.validHeights"),
    ("Intent", "verify.intent"),
    ("spend nonce", "verify.nonce"),
    ("role", "review.role"),
    ("Role", "review.role"),
    ("epoch", "verify.epoch"),
    ("round", "review.round"),
    ("Round", "review.round"),
    ("valid heights", "review.validHeights"),
    ("exact fee", "verify.fee"),
    ("subject", "verify.subject"),
    ("action nonce", "review.actionNonce"),
    ("Document", "review.document"),
    ("Parties", "review.party"),
    ("Payer", "verify.payer"),
    ("Local height", "verify.height"),
    ("record", "review.record"),
    ("Agreement", "review.agreement"),
    ("Application", "review.application"),
    ("Proposal", "review.proposal"),
    ("Previous", "verify.previous"),
    ("Commitment", "review.commitment"),
    ("Frozen target", "wallet.target"),
    ("Old epoch", "review.oldEpoch"),
    ("ready height", "wallet.ready"),
    ("Local inclusion height", "custody.height"),
    ("reserved fee", "verify.reserved"),
    ("native test asset", "review.nativeAsset"),
];
fn segment(s: &str) -> Vec<Part> {
    if s == "all keys of each selected member required" {
        return vec![label("wallet.allComponents")];
    }
    if s == "N0 local signing request v1" {
        return vec![text("N0 · "), label("review.canonical"), text(" · v1")];
    }
    if let Some(value) = s
        .strip_prefix("Registry: ")
        .and_then(|v| v.split_once(" / "))
    {
        return vec![
            label("verify.registryVersion"),
            text(" "),
            text(value.0),
            text(" · "),
            label("verify.registryDigest"),
            text(" "),
            text(value.1),
        ];
    }
    if let Some(value) = s
        .strip_prefix("Asset: ")
        .and_then(|v| v.strip_suffix(" (native)"))
    {
        return field("review.nativeAsset", value);
    }
    for (prefix, key) in LABELS {
        let Some(rest) = s.strip_prefix(prefix) else {
            continue;
        };
        let Some(value) = rest.strip_prefix(": ").or_else(|| rest.strip_prefix(' ')) else {
            continue;
        };
        if value == "first round" && *prefix == "Previous" {
            return vec![label(key), text(" "), label("review.firstRound")];
        }
        let value = match *key {
            "review.validHeights" => value.replace(" through ", "–"),
            "verify.threshold" | "wallet.recoveryMembers" => value.replace(" of ", " / "),
            _ => value.to_owned(),
        };
        return field(key, &value);
    }
    vec![text(s)]
}

fn line(s: &str) -> Vec<Part> {
    // Quoted documents and names are user data, even when they contain a label separator.
    if let Some(value) = s.strip_prefix("Document text (quoted): ") {
        return field("review.documentText", value);
    }
    if let Some(data) = s.strip_suffix(" bytes").and_then(|v| v.rsplit_once(" · "))
        && data.1.bytes().all(|b| b.is_ascii_digit())
    {
        return vec![
            text(data.0),
            text(" · "),
            text(data.1),
            text(" "),
            label("verify.bytes"),
        ];
    }
    for (prefix, k) in [
        ("Target payment member ", "wallet.paymentMembers"),
        ("Target recovery member ", "wallet.recoveryMembers"),
    ] {
        if let Some((id, tail)) = s
            .strip_prefix(prefix)
            .and_then(|v| v.split_once(" / suite "))
            && let Some((suite, key)) = tail.split_once(" / key ")
        {
            return vec![
                label(k),
                text(" "),
                text(id),
                text(" · "),
                label("review.suite"),
                text(" "),
                text(suite),
                text(" · "),
                label("review.key"),
                text(" "),
                text(key),
            ];
        }
    }
    let mut out = Vec::new();
    for (i, piece) in s.split(" · ").enumerate() {
        if i != 0 {
            out.push(text(" · "));
        }
        out.extend(segment(piece));
    }
    out
}
pub(crate) fn lines(source: &str) -> Lines {
    source.split('\n').map(line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_labels_translate_and_quoted_document_text_stays_exact() {
        let quoted = r#""Amount 7 · fee 9 ─ صارف \"名前\"""#;
        let sample = format!(
            "Round 2 · valid heights 1–9 · exact fee 1\nreport.pdf · application/pdf · 7 bytes\nDocument text (quoted): {quoted}\nIntent ID: {}",
            "ab".repeat(48)
        );
        let rows = lines(&sample);
        assert!(matches!(&rows[2][2],Part::Text(s) if s==quoted));
        assert!(matches!(&rows[1][0],Part::Text(s) if s=="report.pdf · application/pdf"));
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        for tag in [
            "en", "zh-Hans", "zh-Hant", "fr", "de", "ru", "ja", "ar", "es", "ko", "nl", "da", "nb",
            "sv", "fi", "it", "uk",
        ] {
            let language: crate::dialogs::Language =
                serde_json::from_value(serde_json::json!(tag)).unwrap();
            let rendered = language.review(&sample);
            assert!(rendered.contains(quoted));
            assert!(rendered.contains(language.label("review.documentText")));
            assert!(rendered.contains(&"ab".repeat(48)));
            assert!(!language.label("native.unlockKey").is_empty());
        }
    }
}
