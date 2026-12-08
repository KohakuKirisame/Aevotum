import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { usePreferences, type Theme, type LanguageChoice } from "./preferences";
import { Verification } from "./verification";
import { Wallet } from "./wallet";
import { walletTranslator } from "./wallet-messages";
import { Glyph } from "./glyph";
import mark from "./mark.png";
import lightMark from "./mark-on-dark.png";

export function Vault() {
    const { t, lang, theme, choice, changeTheme, changeLanguage } = usePreferences();
    const w = walletTranslator(lang);
    const [page, setPage] = useState<"wallet" | "verification">("wallet");
    const [openFailed, setOpenFailed] = useState(false);

    async function openCustody() {
        setOpenFailed(false);
        try {
            await invoke("open_custody");
        } catch {
            setOpenFailed(true);
        }
    }

    return (
        <div className="vault-shell">
            <a href="#workspace" className="skip">{t("skip")}</a>
            <header className="vault-rail">
                <div className="brand">
                    <picture>
                        {theme === "system" && <source media="(prefers-color-scheme: dark)" srcSet={lightMark} />}
                        <img width="37" height="37" src={theme === "dark" ? lightMark : mark} alt="" />
                    </picture>
                    <div><strong>Aevotum</strong><span>Vault Desktop</span></div>
                </div>
                <nav aria-label={w("navigation")} className="vault-navigation">
                    {(["wallet", "verification"] as const).map(item =>
                        <button key={item} id={"nav-" + item} type="button" aria-current={page === item ? "page" : undefined}
                            onClick={() => {setOpenFailed(false); setPage(item);}}>
                            <Glyph name={item} />{w(item)}
                        </button>
                    )}
                    <button id="nav-custody" type="button" onClick={openCustody}>
                        <Glyph name="custody" />{w("custody")}
                    </button>
                </nav>
                <div className="rail-preferences">
                    <label className="preference"><span>{t("theme")}</span>
                        <select id="theme" value={theme} onChange={e => changeTheme(e.target.value as Theme)}>
                            {(["system", "light", "dark"] as const).map(v => <option key={v} value={v}>{t(v)}</option>)}
                        </select>
                    </label>
                    <label className="preference"><span>{t("locale")}</span>
                        <select id="language" value={choice} onChange={e => changeLanguage(e.target.value as LanguageChoice)}>
                            <option value="system">{t("system")}</option>
                            <option lang="en" value="en">English</option>
                            <option lang="zh-Hans" value="zh-Hans">简体中文</option>
                            <option lang="zh-Hant" value="zh-Hant">繁體中文</option>
                        </select>
                    </label>
                </div>
            </header>
            <main id="workspace" aria-labelledby="workspace-title" tabIndex={-1} data-enter>
                {openFailed && <p className="reason" role="alert">{w("windowFailed")}</p>}
                <Wallet active={page === "wallet"} lang={lang} openCustody={openCustody} />
                <Verification active={page === "verification"} lang={lang} t={t} />
            </main>
        </div>
    );
}
