import type { Policy, RequestReview } from "./review-types";
import type { Translate } from "./messages";
import { Fields } from "./review-fields";

function Members({ policy, t }: { policy: Policy; t: Translate }) {
    return (
        <div className="members">
            <p>
                {t("threshold")}{" "}
                <strong>
                    {policy.threshold} / {policy.members.length}
                </strong>
            </p>
            <p className="hint">{t("componentRule")}</p>
            {policy.members.map((m) => (
                <details key={m.id}>
                    <summary>
                        <span className="member-id" title={m.id}>
                            {m.id}
                        </span>
                        <span>{m.all_of.map((k) => k.suite).join(" + ")}</span>
                    </summary>
                    <Fields
                        rows={[
                            [t("participant"), m.id],
                            ...m.all_of.map((k): [string, string] => [
                                k.suite,
                                k.key_id,
                            ]),
                        ]}
                    />
                </details>
            ))}
        </div>
    );
}

export function RequestView({ r, t }: { r: RequestReview; t: Translate }) {
    const target = r.target;
    return (
        <>
            <div className="metrics">
                <div>
                    <span>{t("purpose")}</span>
                    <b>{t(r.purpose)}</b>
                </div>
                <div>
                    <span>{t("epoch")}</span>
                    <b>{r.epoch}</b>
                </div>
                <div>
                    <span>{t("lastHeight")}</span>
                    <b>{r.as_of_height}</b>
                </div>
            </div>
            <h3>{t("target")}</h3>
            {target.kind === "payment" ? (
                <Fields
                    rows={[
                        [t("recipient"), target.recipient],
                        [t("amount"), target.amount],
                        [t("asset"), target.asset_id],
                    ]}
                />
            ) : (
                <Fields
                    rows={[
                        [t("targetDigest"), target.digest],
                        [t("nextEpoch"), target.next_epoch],
                        [t("delay"), target.delay],
                        [t("reserved"), target.reserved_fee],
                        [t("newPay"), target.next_payment_policy],
                        [t("newRecovery"), target.next_recovery_commitment],
                    ]}
                />
            )}
            <h3>{t("authority")}</h3>
            <Fields
                rows={[
                    [t("subject"), r.subject],
                    [t("policy"), r.policy_digest],
                    [t("recoveryPrint"), r.recovery_fingerprint],
                    [
                        t(r.purpose === "spend" ? "nonce" : "recoverySeq"),
                        r.sequence,
                    ],
                    [t("fee"), r.fee],
                    [t("payer"), r.fee_payer],
                    [t("validFrom"), r.valid_from],
                    [t("expires"), r.expires_at],
                ]}
            />
            <details open>
                <summary>{t("requiredMembers")}</summary>
                <Members policy={r.signing_policy} t={t} />
            </details>
            {target.kind === "recovery" && (
                <>
                    <details>
                        <summary>{t("newPay")}</summary>
                        <Members policy={target.payment} t={t} />
                    </details>
                    <details>
                        <summary>{t("newRecovery")}</summary>
                        <Members policy={target.recovery} t={t} />
                    </details>
                </>
            )}
            <details>
                <summary>{t("contextIds")}</summary>
                <Fields
                    rows={[
                        [t("chain"), r.chain_id],
                        [t("genesis"), r.genesis],
                        [t("registryVersion"), r.registry_version],
                        [t("registryDigest"), r.registry_digest],
                        [t("endpoint"), r.verified_endpoint],
                        [t("intent"), r.intent_id],
                        [t("exchange"), r.exchange_id],
                    ]}
                />
            </details>
            <details>
                <summary>{t("canonical")}</summary>
                <pre lang="en" data-canonical-review>
                    {r.review}
                </pre>
            </details>
        </>
    );
}
