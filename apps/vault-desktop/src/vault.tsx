import { useState } from "react";
import { invoke } from "./bridge";
import { usePreferences } from "./preferences";
import { PreferenceControls } from "./preference-controls";
import { Verification } from "./verification";
import { Wallet } from "./wallet";
import { walletTranslator } from "./wallet-messages";
import { Glyph } from "./glyph";
import mark from "./mark.png";
import lightMark from "./mark-on-dark.png";

export function Vault() {
    const settings=usePreferences();
    const {t,lang,theme}=settings;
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
                <PreferenceControls settings={settings} className="rail-preferences" />
            </header>
            <main id="workspace" aria-labelledby="workspace-title" tabIndex={-1} data-enter>
                {openFailed && <p className="reason" role="alert">{w("windowFailed")}</p>}
                <Wallet active={page === "wallet"} lang={lang} openCustody={openCustody} />
                <Verification active={page === "verification"} lang={lang} t={t} />
            </main>
        </div>
    );
}
