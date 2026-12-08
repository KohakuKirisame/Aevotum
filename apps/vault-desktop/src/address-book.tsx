import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Fields } from "./review-fields";
import type { Language } from "./messages";
import { walletTranslator, walletErrors } from "./wallet-messages";

export type NetworkIdentity = {network: string; chain_id: string; genesis: string};
export type BookEntry = NetworkIdentity & {subject: string; alias: string};
export function sameNetwork(a: NetworkIdentity, b: NetworkIdentity) {
    return a.chain_id === b.chain_id && a.genesis === b.genesis && a.network === b.network;
}
const matches = (a: BookEntry, b: BookEntry) => a.subject === b.subject && sameNetwork(a, b);
const compact = (s: string) => s.slice(0, 10) + "…" + s.slice(-8);

export function AddressBook({lang, pin, address, picked, verified, disabled, choose, forget}: {
    lang: Language; pin: NetworkIdentity | null; address: string; picked: BookEntry | null;
    verified: string[]; disabled: boolean; choose: (entry: BookEntry) => void; forget: (entry: BookEntry) => void;
}) {
    const t = walletTranslator(lang);
    const [entries, setEntries] = useState<BookEntry[]>([]);
    const [ready, setReady] = useState(false);
    const [writing, setWriting] = useState(false);
    const [error, setError] = useState("");
    const [revision, setRevision] = useState(0);
    const [open, setOpen] = useState(false);
    const [edited, setEdited] = useState<string | null>(null);
    const identity = picked ?? pin;
    const existing = entries.find(e => e.subject === address && identity && sameNetwork(e, identity));
    const alias = edited ?? existing?.alias ?? "";
    useEffect(() => {
        let alive = true;
        setReady(false);
        async function read() {
            for (let attempt = 0; ; attempt++) {
                try {return await invoke<BookEntry[]>("wallet_book_list");}
                catch (e) {
                    if (!alive || String(e) !== "ADDRESS_BOOK_BUSY" || attempt >= 2) throw e;
                    await new Promise(resolve => setTimeout(resolve, 80));
                    if (!alive) return [];
                }
            }
        }
        read().then(items => {
            if (!alive) return;
            setEntries(items);
            if (items.length) setOpen(true);
            setReady(true);
        }).catch(e => { if (alive) {setError(String(e)); setOpen(true);} });
        return () => {alive = false;};
    }, [revision]);
    useEffect(() => {setEdited(null);}, [address, identity?.chain_id, identity?.genesis]);
    async function change(remove: boolean) {
        if (!identity || !ready || writing || (remove && !existing)) return;
        const entry: BookEntry = {network: identity.network, chain_id: identity.chain_id, genesis: identity.genesis,
            subject: address, alias: alias.trim()};
        setWriting(true);
        setError("");
        try {
            const updated = remove
                ? await invoke<BookEntry[]>("wallet_book_remove", {input: {entry: existing}})
                : await invoke<BookEntry[]>("wallet_book_save", {input: {
                    entry, ...(existing ? {expected_alias: existing.alias} : {}),
                }});
            setEntries(updated);
            if (remove && existing) forget(existing);
            setEdited(null);
        } catch (e) {
            const code = String(e);
            setError(code);
            if (code === "ADDRESS_BOOK_CONFLICT") {
                setEdited(null);
                setRevision(n => n + 1);
            }
        } finally {setWriting(false);}
    }
    const blocked = disabled || writing || !ready;
    return <details className="book" open={open} onToggle={e => setOpen(e.currentTarget.open)}>
        <summary>{t("addressBook")}{entries.length > 0 && <span> · {entries.length}</span>}</summary>
        <div className="book-content">
            {entries.length > 0 && <ul className="book-list">{entries.map(e => {
                const proved = !!pin && sameNetwork(e, pin) && verified.includes(e.subject);
                return <li key={e.chain_id + e.genesis + e.subject}><button type="button" disabled={blocked}
                    title={e.network + "\n" + e.genesis + "\n" + e.subject} aria-pressed={!!picked && matches(picked, e)} onClick={() => {setEdited(null); choose(e);}}>
                    <strong>{e.alias || compact(e.subject)}</strong>
                    <span>{e.alias && compact(e.subject) + " · "}{compact(e.chain_id)}</span>
                    <small>{t(proved ? "checkedHere" : "needsProof")}</small>
                </button></li>;
            })}</ul>}
            {picked && <details><summary>{t("savedNetwork")}</summary><Fields rows={[
                [t("networkName"), picked.network], [t("chain"), picked.chain_id], [t("genesis"), picked.genesis],
            ]} /></details>}
            <p className="field-hint">{t(identity ? "bookScope" : "bookNeedsNetwork")}</p>
            <label className="field" htmlFor="book-alias">{t("alias")}</label>
            <input id="book-alias" value={alias} disabled={blocked || !identity} autoComplete="off"
                onChange={e => setEdited(Array.from(e.target.value).slice(0, 32).join(""))} />
            <div className="book-actions">
                <button type="button" className="secondary" disabled={blocked || !identity || !/^[0-9a-f]{96}$/.test(address)}
                    onClick={() => change(false)}>{t(existing ? "updateAlias" : "saveAddress")}</button>
                {existing && <button type="button" className="text-button" disabled={blocked} onClick={() => change(true)}>{t("removeAddress")}</button>}
            </div>
            {error && <div role="status" className="book-error">{t(walletErrors[error] ?? "failed")}
                <button type="button" className="text-button" disabled={writing} onClick={() => {setError(""); setRevision(n => n + 1);}}>{t("reloadBook")}</button>
            </div>}
        </div>
    </details>;
}
