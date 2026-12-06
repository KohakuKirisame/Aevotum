import { useMemo } from "react";
import {
    checkNames,
    reasons,
    errors,
    type Label,
    type Translate,
} from "./messages";
import { Fields } from "./review-fields";
import { HistoryView } from "./history";
import { RequestView } from "./request";
import type {
    Checkpoint,
    Evidence,
    HistoryEvent,
    Review,
    Selection,
    View,
} from "./review-types";

function EvidenceChecks({ r, t }: { r: Evidence; t: Translate }) {
    return (
        <>
            <h3>{t("checks")}</h3>
            <dl className="checks">
                {Object.entries(r.checks).map(([name, value]) => (
                    <div key={name}>
                        <dt>{t(checkNames[name])}</dt>
                        <dd data-status={value}>{t(value)}</dd>
                    </div>
                ))}
            </dl>
            <h3>{t("evidenceIdentity")}</h3>
            <Fields
                rows={[
                    [t("inputDigest"), r.input_digest],
                    [t("genesis"), r.trusted_genesis],
                    [
                        t("endpoint"),
                        r.expected_endpoint &&
                            [
                                r.expected_endpoint.event_count,
                                r.expected_endpoint.height,
                                r.expected_endpoint.execution_digest,
                            ].join(":"),
                    ],
                    [t("stateDigest"), r.terminal?.state_digest],
                    [t("signatureScope"), t("acceptedScope")],
                    [t("freshness"), t("unknown")],
                    [t("finality"), t("localOnly")],
                ]}
            />
        </>
    );
}
export function ResultPanel({
    result,
    view,
    file,
    checkpoint,
    failure,
    t,
}: {
    result: Review | null;
    view: View;
    file: Selection | null;
    checkpoint: Checkpoint;
    failure: string | null;
    t: Translate;
}) {
    const report: Evidence | null = useMemo(
        () => (result?.kind === "evidence" ? JSON.parse(result.report) : null),
        [result],
    );
    const history: HistoryEvent[] | null = useMemo(
        () =>
            result?.kind === "evidence" && result.history !== null
                ? JSON.parse(result.history)
                : null,
        [result],
    );
    const ready = !!(
        file &&
        checkpoint.trusted_genesis &&
        checkpoint.expected_endpoint
    );
    const outcome =
        report?.outcome ??
        (failure ? "rejected" : result ? "reviewed" : "pending");
    const title = report
        ? report.outcome === "verified"
            ? t("matched") + " " + report.as_of_height
            : t("rejected")
        : failure
          ? t(view === "request" ? "requestRejected" : "rejected")
          : result
            ? t("reviewed")
            : t(file ? (ready ? "ready" : "needTrust") : "waiting");
    const phase: Record<string, Label> = { ...checkNames, trust: "trustStage" };
    return (
        <section
            className="result-pane"
            data-view={view}
            data-outcome={outcome}
            aria-label={t(
                view === "history"
                    ? "history"
                    : view === "request"
                      ? "requestResult"
                      : "result",
            )}
        >
            <div className="result-head">
                <span className="section-label">
                    {t(
                        view === "history"
                            ? "history"
                            : view === "request"
                              ? "requestResult"
                              : "result",
                    )}
                </span>
                <code className="protocol">
                    {view === "request"
                        ? "vault-request-v1"
                        : "local-replay-v1"}
                </code>
            </div>
            <div className="verdict" aria-live="polite">
                <i aria-hidden="true" />
                <h2>{title}</h2>
            </div>
            {report?.error && (
                <div className="reason" role="status">
                    <strong>
                        {reasons[report.error.code]
                            ? t(reasons[report.error.code])
                            : t("diagnosis")}
                    </strong>
                    <Fields
                        rows={[
                            [
                                t("diagnosis"),
                                phase[report.error.stage]
                                    ? t(phase[report.error.stage])
                                    : report.error.stage,
                            ],
                            [t("errorCode"), report.error.code],
                            [t("eventIndex"), report.error.event_index],
                            [t("cause"), report.error.cause],
                        ]}
                    />
                </div>
            )}
            {failure && (
                <div className="reason">
                    <strong>{t(errors[failure] ?? "nativeError")}</strong>
                    <code>{failure}</code>
                </div>
            )}
            {!result && !failure && (
                <>
                    <p className="muted">
                        {t(
                            view === "history"
                                ? "historyHint"
                                : view === "request"
                                  ? "requestHint"
                                  : "initialBody",
                        )}
                    </p>
                    <div className="trace">
                        <div>
                            <span className="node n1" />
                            <strong>{t("start")}</strong>
                            <code>
                                {checkpoint.trusted_genesis.slice(0, 10) || "—"}
                            </code>
                        </div>
                        <div>
                            <span className="node n2" />
                            <strong>{t("end")}</strong>
                            <code>
                                {checkpoint.expected_endpoint
                                    .split(":")[2]
                                    ?.slice(0, 10) || "—"}
                            </code>
                        </div>
                    </div>
                </>
            )}
            {report?.terminal && (
                <div className="metrics">
                    <div>
                        <span>{t("eventCount")}</span>
                        <b>{report.terminal.event_count}</b>
                    </div>
                    <div>
                        <span>{t("acceptedOps")}</span>
                        <b>{report.counts?.accepted_operations}</b>
                    </div>
                    <div>
                        <span>{t("declinedOps")}</span>
                        <b>{report.counts?.rejected_operations}</b>
                    </div>
                </div>
            )}
            {report && view === "evidence" && (
                <EvidenceChecks r={report} t={t} />
            )}
            {view === "history" &&
                (history !== null ? (
                    <HistoryView
                        key={result?.request_id}
                        events={history}
                        t={t}
                    />
                ) : (
                    report && <p className="muted">{t("historyUnavailable")}</p>
                ))}
            {result?.kind === "request" && <RequestView r={result} t={t} />}
            {report && (
                <details>
                    <summary>{t("raw")}</summary>
                    <pre lang="en" data-report-json>
                        {JSON.stringify(report, null, 2)}
                    </pre>
                </details>
            )}
        </section>
    );
}
