export type Kind = "evidence" | "request";
export type View = Kind | "history";
export type Selection = { id: string; kind: Kind; bytes: string; name: string };
export type Checkpoint = { trusted_genesis: string; expected_endpoint: string };
export type Evidence = {
    outcome: "verified" | "rejected";
    evidence_profile: string;
    report_profile: string;
    as_of_height: string | null;
    trusted_genesis: string | null;
    input_digest: string | null;
    input_bytes: string | null;
    expected_endpoint: {
        event_count: string;
        height: string;
        execution_digest: string;
    } | null;
    checks: Record<string, "passed" | "failed" | "not_evaluated">;
    error: {
        stage: string;
        code: string;
        event_index: string | null;
        cause: string | null;
    } | null;
    counts: {
        accepted_operations: string;
        rejected_operations: string;
        height_events: string;
        successful_signature_checks: string;
    } | null;
    terminal: {
        event_count: string;
        height: string;
        execution_digest: string;
        state_digest: string;
        event_head: string;
    } | null;
};
export type HistoryEvent = {
    index: string;
    height: string;
    action:
        | "height"
        | "create"
        | "spend"
        | "recovery_begin"
        | "recovery_complete"
        | "submission";
    subject: string | null;
    intent_id: string | null;
    epoch_before: string | null;
    epoch_after: string | null;
    authority_after: "active" | "frozen" | null;
    outcome: "accepted" | "rejected";
    stage: string | null;
    code: string;
    receipt_digest: string;
};
export type Policy = {
    threshold: string;
    members: { id: string; all_of: { suite: string; key_id: string }[] }[];
};
type Target =
    | { kind: "payment"; recipient: string; amount: string; asset_id: string }
    | {
          kind: "recovery";
          digest: string;
          next_epoch: string;
          next_payment_policy: string;
          next_recovery_commitment: string;
          delay: string;
          reserved_fee: string;
          payment: Policy;
          recovery: Policy;
      };
export type RequestReview = {
    kind: "request";
    request_id: string;
    exchange_id: string;
    intent_id: string;
    subject: string;
    purpose: "spend" | "recovery";
    fee: string;
    epoch: string;
    sequence: string;
    review: string;
    chain_id: string;
    genesis: string;
    registry_version: string;
    registry_digest: string;
    as_of_height: string;
    verified_endpoint: string;
    valid_from: string;
    expires_at: string;
    fee_payer: string;
    policy_digest: string;
    recovery_fingerprint: string;
    signing_policy: Policy;
    target: Target;
};
export type Review =
    | {
          kind: "evidence";
          request_id: string;
          report: string;
          history: string | null;
      }
    | RequestReview;
