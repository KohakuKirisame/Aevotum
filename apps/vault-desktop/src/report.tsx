import type { Label, Translate } from "./messages";
import { checkNames } from "./messages";
export type Kind = "evidence" | "request";
export type Selection = { id: string; kind: Kind; bytes: string; name: string };
export type Checkpoint = { trusted_genesis: string; expected_endpoint: string };
type Evidence = {
    outcome: "verified" | "rejected";
    as_of_height: string | null;
    expected_endpoint: { event_count: string } | null;
    checks: Record<string, "passed" | "failed" | "not_evaluated">;
    error: { stage: string; code: string } | null;
};
export type Review =
    | { kind: "evidence"; request_id: string; report: string }
    | {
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
      };
const badge = (value: string) =>
    value.length > 18 ? value.slice(0, 8) + "…" + value.slice(-6) : value;
export function ResultPanel({
    result,
    kind,
    file,
    checkpoint,
    t,
}: {
    result: Review | null;
    kind: Kind;
    file: Selection | null;
    checkpoint: Checkpoint;
    t: Translate;
}) {
    const report: Evidence | null =
        result?.kind === "evidence" ? JSON.parse(result.report) : null;
    const ready = !!(
        file &&
        checkpoint.trusted_genesis &&
        checkpoint.expected_endpoint
    );
    const title = report
        ? report.outcome === "verified"
            ? t("matched") + " " + report.as_of_height
            : t("rejected")
        : result
          ? t("reviewed")
          : t(file ? (ready ? "ready" : "needTrust") : "waiting");
    const phase: Record<string, Label> = { ...checkNames, trust: "trustStage" };
    return (
        <aside
            aria-label={t(kind === "evidence" ? "result" : "requestResult")}
            className="result-pane"
            data-outcome={report?.outcome ?? (result ? "reviewed" : "pending")}
        >
            <div className="result-head">
                <span className="section-label">
                    {t(kind === "evidence" ? "result" : "requestResult")}
                </span>
                <span className="protocol">
                    {kind === "evidence"
                        ? "local-replay-v1"
                        : "vault-request-v1"}
                </span>
            </div>
            <div className="verdict" aria-live="polite">
                <i aria-hidden="true" />
                <h2>{title}</h2>
            </div>
            {!result && <p className="muted">{t("initialBody")}</p>}
            {report?.error && (
                <p className="reason">
                    {t("diagnosis")} ·{" "}
                    {phase[report.error.stage]
                        ? t(phase[report.error.stage])
                        : report.error.stage}
                    <br />
                    <code>{report.error.code}</code>
                </p>
            )}
            <div className="trace" role="group" aria-label={t("flow")}>
                <div>
                    <span className="node n1" />
                    <strong>{t("start")}</strong>
                    <code>{badge(checkpoint.trusted_genesis) || "—"}</code>
                </div>
                <div>
                    <span className="node n2" />
                    <strong>{t("end")}</strong>
                    <code>
                        {badge(
                            checkpoint.expected_endpoint.split(":")[2] ?? "",
                        ) || "—"}
                    </code>
                </div>
            </div>
            {report && (
                <>
                    <div className="result-metrics">
                        <div>
                            <span>{t("lastHeight")}</span>
                            <b>{report.as_of_height ?? "—"}</b>
                        </div>
                        <div>
                            <span>{t("freshness")}</span>
                            <b>{t("unknown")}</b>
                        </div>
                    </div>
                    <h3>{t("checks")}</h3>
                    <dl className="checks">
                        {Object.entries(report.checks).map(([name, value]) => (
                            <div key={name}>
                                <dt>{t(checkNames[name])}</dt>
                                <dd data-status={value}>{t(value)}</dd>
                            </div>
                        ))}
                    </dl>
                    <details>
                        <summary>{t("raw")}</summary>
                        <pre lang="en">{JSON.stringify(report, null, 2)}</pre>
                    </details>
                </>
            )}
            {result?.kind === "request" && (
                <>
                    <dl className="facts">
                        {(
                            [
                                ["purpose", t(result.purpose)],
                                ["fee", result.fee],
                                ["epoch", result.epoch],
                                ["seq", result.sequence],
                                ["subject", result.subject],
                                ["intent", result.intent_id],
                                ["exchange", result.exchange_id],
                            ] as [Label, string][]
                        ).map(([name, value]) => (
                            <div key={name}>
                                <dt>{t(name)}</dt>
                                <dd>{value}</dd>
                            </div>
                        ))}
                    </dl>
                    <details>
                        <summary>{t("canonical")}</summary>
                        <pre lang="en">{result.review}</pre>
                    </details>
                </>
            )}
        </aside>
    );
}
