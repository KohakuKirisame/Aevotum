import { useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { errors, type Label } from "./messages";
import { usePreferences, type Theme, type LanguageChoice } from "./preferences";
import { ResultPanel } from "./report";
import type { View, Kind, Selection, Checkpoint, Review } from "./review-types";
import mark from "./mark.png";
import lightMark from "./mark-on-dark.png";

const empty: Checkpoint = { trusted_genesis: "", expected_endpoint: "" };
const call = <T,>(name: string, input: object) => invoke<T>(name, { input });
export function Vault() {
    const { t, lang, theme, choice, changeTheme, changeLanguage } =
        usePreferences();
    const [view, setView] = useState<View>("evidence");
    const kind: Kind = view === "request" ? "request" : "evidence";
    const [failure, setFailure] = useState<string | null>(null);
    const [file, setFile] = useState<Selection | null>(null);
    const [checkpoint, setCheckpoint] = useState<Checkpoint>(empty);
    const [result, setResult] = useState<Review | null>(null);
    const [notice, setNotice] = useState<{ key: Label; code?: string } | null>(
        null,
    );
    const [busy, setBusy] = useState<Label | null>(null);
    const revision = useRef(0);
    function reset() {
        setFailure(null);
        revision.current++;
        setResult(null);
        setNotice(null);
        setBusy(null);
    }
    async function run(label: Label, task: () => Promise<() => void>) {
        const ticket = ++revision.current;
        if (label !== "saving") setFailure(null);
        setBusy(label);
        setNotice(null);
        try {
            const apply = await task();
            if (revision.current === ticket) apply();
        } catch (error) {
            if (revision.current === ticket) {
                const code = String(error);
                if (label === "checking")
                    setFailure(
                        /^[A-Z_]{1,48}$/.test(code) ? code : "HOST_FAILURE",
                    );
                setNotice({
                    key:
                        label === "saving" && code === "CANCELLED"
                            ? "saveCancelled"
                            : (errors[code] ?? "nativeError"),
                    code:
                        !errors[code] && /^[A-Z_]{1,48}$/.test(code)
                            ? code
                            : undefined,
                });
            }
        } finally {
            if (revision.current === ticket) setBusy(null);
        }
    }
    function changeView(next: View) {
        if ((view === "request") !== (next === "request")) {
            reset();
            setFile(null);
        }
        setView(next);
    }
    function choose() {
        setFile(null);
        setResult(null);
        void run("opening", async () => {
            const item = await call<Selection>("select_input", {
                kind,
                language: lang,
            });
            return () => setFile(item);
        });
    }
    function chooseCheckpoint() {
        setResult(null);
        setCheckpoint(empty);
        void run("openingContext", async () => {
            const c = await call<Checkpoint>("select_checkpoint", {
                language: lang,
            });
            return () => setCheckpoint(c);
        });
    }
    function edit(key: keyof Checkpoint, value: string) {
        reset();
        setCheckpoint((previous) => ({ ...previous, [key]: value }));
    }
    function review() {
        if (!file) return;
        setResult(null);
        void run("checking", async () => {
            const r = await call<Review>("review_input", {
                id: file.id,
                checkpoint,
            });
            return () => setResult(r);
        });
    }
    function save() {
        if (result?.kind !== "evidence") return;
        void run("saving", async () => {
            await call("export_report", {
                request_id: result.request_id,
                language: lang,
            });
            return () => setNotice({ key: "saved" });
        });
    }
    const inDialog = !!busy && busy !== "checking";
    return (
        <>
            <header>
                <div className="wrap topline">
                    <a href="#workspace" className="skip">
                        {t("skip")}
                    </a>
                    <div className="brand">
                        <picture>
                            {theme === "system" && (
                                <source
                                    media="(prefers-color-scheme: dark)"
                                    srcSet={lightMark}
                                />
                            )}
                            <img
                                width={37}
                                height={37}
                                src={theme === "dark" ? lightMark : mark}
                                alt=""
                            />
                        </picture>
                        <strong>Aevotum</strong>
                        <span>Vault Desktop</span>
                    </div>
                    <div className="preferences">
                        <button type="button" className="custody-entry" onClick={()=>{void invoke("open_custody").catch(()=>setNotice({key:"nativeError",code:"WINDOW_UNAVAILABLE"}));}}>
                            {lang==="en"?"Signing and recovery":lang==="zh-Hans"?"签署与恢复":"簽署與恢復"}
                        </button>
                        <label className="preference">
                            <span>{t("theme")}</span>
                            <select
                                id="theme"
                                value={theme}
                                onChange={(e) =>
                                    changeTheme(e.target.value as Theme)
                                }
                            >
                                {(["system", "light", "dark"] as const).map(
                                    (v) => (
                                        <option key={v} value={v}>
                                            {t(v)}
                                        </option>
                                    ),
                                )}
                            </select>
                        </label>
                        <label className="preference">
                            <span>{t("locale")}</span>
                            <select
                                id="language"
                                value={choice}
                                onChange={(e) =>
                                    changeLanguage(
                                        e.target.value as LanguageChoice,
                                    )
                                }
                            >
                                <option value="system">{t("system")}</option>
                                <option lang="en" value="en">
                                    English
                                </option>
                                <option lang="zh-Hans" value="zh-Hans">
                                    简体中文
                                </option>
                                <option lang="zh-Hant" value="zh-Hant">
                                    繁體中文
                                </option>
                            </select>
                        </label>
                    </div>
                </div>
            </header>
            <main
                id="workspace"
                className="wrap"
                aria-labelledby="workspace-title"
                tabIndex={-1}
                data-enter
            >
                <div className="intro">
                    <div>
                        <h1 id="workspace-title">{t("title")}</h1>
                        <p>{t("intro")}</p>
                    </div>
                    <div className="read-mode">
                        <i />
                        {t("readonly")}
                    </div>
                </div>
                <nav className="view-tabs" aria-label={t("views")}>
                    {(["request", "evidence", "history"] as const).map((v) => (
                        <button
                            type="button"
                            id={"view-" + v}
                            key={v}
                            disabled={inDialog}
                            aria-pressed={view === v}
                            onClick={() => changeView(v)}
                        >
                            {t(
                                v === "request"
                                    ? "requestResult"
                                    : v === "evidence"
                                      ? "evidenceView"
                                      : "history",
                            )}
                        </button>
                    ))}
                </nav>
                <div className="work">
                    <section
                        className="worksheet"
                        aria-labelledby="source-heading"
                    >
                        <h2 id="source-heading">{t("source")}</h2>
                        <div className="file">
                            <span className="page-icon" aria-hidden="true" />
                            <div>
                                <strong title={file?.name}>
                                    {file?.name ?? t("selectFile")}
                                </strong>
                                <small>
                                    {file
                                        ? new Intl.NumberFormat(lang).format(
                                              BigInt(file.bytes),
                                          ) +
                                          " " +
                                          t("bytes")
                                        : t(
                                              kind === "evidence"
                                                  ? "replayFile"
                                                  : "requestFile",
                                          ) +
                                          " · " +
                                          (kind === "evidence"
                                              ? ".evidence"
                                              : ".avreq")}
                                </small>
                            </div>
                            <button
                                className="secondary"
                                disabled={inDialog}
                                onClick={choose}
                            >
                                {t(file ? "replace" : "browse")}
                            </button>
                        </div>
                        <div className="context">
                            <h2>{t("checkpoint")}</h2>
                            <button
                                className="text-button"
                                disabled={inDialog}
                                onClick={chooseCheckpoint}
                            >
                                {t("load")}
                            </button>
                        </div>
                        <p className="hint">{t("hint")}</p>
                        <label className="field" htmlFor="genesis">
                            {t("genesis")}
                        </label>
                        <input
                            id="genesis"
                            dir="ltr"
                            spellCheck={false}
                            autoComplete="off"
                            maxLength={96}
                            disabled={inDialog}
                            value={checkpoint.trusted_genesis}
                            placeholder={t("genesisPlaceholder")}
                            onChange={(e) =>
                                edit("trusted_genesis", e.target.value)
                            }
                        />
                        <label className="field" htmlFor="endpoint">
                            {t("endpoint")}
                        </label>
                        <input
                            id="endpoint"
                            dir="ltr"
                            spellCheck={false}
                            autoComplete="off"
                            maxLength={138}
                            disabled={inDialog}
                            value={checkpoint.expected_endpoint}
                            placeholder={t("endpointPlaceholder")}
                            onChange={(e) =>
                                edit("expected_endpoint", e.target.value)
                            }
                        />
                        <div className="actions">
                            <button
                                className="primary"
                                disabled={
                                    !!busy ||
                                    !file ||
                                    (kind === "request" &&
                                        (!checkpoint.trusted_genesis ||
                                            !checkpoint.expected_endpoint))
                                }
                                onClick={review}
                            >
                                {t(kind === "evidence" ? "verify" : "inspect")}{" "}
                                <span aria-hidden="true">→</span>
                            </button>
                            {result?.kind === "evidence" && (
                                <button
                                    className="secondary"
                                    disabled={!!busy}
                                    onClick={save}
                                >
                                    {t("save")}
                                </button>
                            )}
                        </div>
                        <output aria-live="polite">
                            {busy
                                ? t(busy)
                                : notice
                                  ? t(notice.key) +
                                    (notice.code
                                        ? " (" + notice.code + ")"
                                        : "")
                                  : ""}
                        </output>
                    </section>
                    <ResultPanel
                        result={result}
                        view={view}
                        failure={failure}
                        file={file}
                        checkpoint={checkpoint}
                        t={t}
                    />
                </div>
            </main>
        </>
    );
}
