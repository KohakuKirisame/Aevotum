import { useState } from "react";
import { type Label, type Translate, reasons } from "./messages";
import type { HistoryEvent } from "./review-types";
import { Fields } from "./review-fields";

const actions: Record<HistoryEvent["action"], Label> = {
    height: "advance",
    create: "create",
    spend: "spend",
    recovery_begin: "recovery",
    recovery_complete: "complete",
    submission: "submission",
};
const pageSize = 12;
export function HistoryView({
    events,
    t,
}: {
    events: HistoryEvent[];
    t: Translate;
}) {
    const [filter, setFilter] = useState<
        "operations" | "allEvents" | "declined"
    >("operations");
    const [page, setPage] = useState(0);
    const rows = events.filter(
        (e) =>
            filter === "allEvents" ||
            (filter === "declined"
                ? e.outcome === "rejected"
                : e.action !== "height"),
    );
    const pages = Math.max(1, Math.ceil(rows.length / pageSize));
    const visible = rows.slice(page * pageSize, (page + 1) * pageSize);
    return (
        <section className="history" aria-label={t("history")}>
            <div className="subhead">
                <h3>{t("orderedHistory")}</h3>
                <select
                    aria-label={t("filter")}
                    value={filter}
                    onChange={(e) => {
                        setFilter(e.target.value as typeof filter);
                        setPage(0);
                    }}
                >
                    {(["operations", "allEvents", "declined"] as const).map(
                        (f) => (
                            <option key={f} value={f}>
                                {t(f)}
                            </option>
                        ),
                    )}
                </select>
            </div>
            {!rows.length && <p className="muted">{t("noEvents")}</p>}
            <ol className="event-list">
                {visible.map((e) => {
                    const epoch =
                        e.epoch_after === null && e.epoch_before === null
                            ? null
                            : e.epoch_before === e.epoch_after
                              ? e.epoch_after
                              : (e.epoch_before ?? "—") +
                                " → " +
                                (e.epoch_after ?? "—");
                    return (
                        <li
                            key={e.index}
                            data-index={e.index}
                            data-outcome={e.outcome}
                        >
                            <details>
                                <summary>
                                    <span className="event-height">
                                        <small>{t("height")}</small>
                                        <b>{e.height}</b>
                                    </span>
                                    <span className="event-description">
                                        <strong>{t(actions[e.action])}</strong>
                                        <span className="event-meta">
                                            #{e.index}
                                            {epoch !== null && (
                                                <>
                                                    {" "}
                                                    · {t("epoch")}{" "}
                                                    <b>{epoch}</b>
                                                </>
                                            )}
                                            {e.authority_after && (
                                                <> · {t(e.authority_after)}</>
                                            )}
                                        </span>
                                        {e.stage && (
                                            <span className="event-reason">
                                                {reasons[e.code] &&
                                                    t(reasons[e.code]) + " · "}
                                                <code>{e.code}</code>
                                            </span>
                                        )}
                                    </span>
                                    <span className="outcome">
                                        {t(
                                            e.outcome === "accepted"
                                                ? "accepted"
                                                : "declined",
                                        )}
                                    </span>
                                </summary>
                                <Fields
                                    rows={[
                                        [t("receiptId"), e.receipt_digest],
                                        [t("subject"), e.subject],
                                        [t("intent"), e.intent_id],
                                        [t("diagnosis"), e.stage],
                                    ]}
                                />
                            </details>
                        </li>
                    );
                })}
            </ol>
            {pages > 1 && (
                <div className="pagination">
                    <button
                        className="secondary"
                        disabled={page === 0}
                        onClick={() => setPage(page - 1)}
                    >
                        {t("previous")}
                    </button>
                    <span>
                        {page + 1} / {pages}
                    </span>
                    <button
                        className="secondary"
                        disabled={page + 1 === pages}
                        onClick={() => setPage(page + 1)}
                    >
                        {t("next")}
                    </button>
                </div>
            )}
        </section>
    );
}
