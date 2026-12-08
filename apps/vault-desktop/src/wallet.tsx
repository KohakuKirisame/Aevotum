import { useRef, useState } from "react";
import { invoke } from "./bridge";
import type { Language } from "./messages";
import { AddressBook, sameNetwork, type BookEntry, type NetworkIdentity } from "./address-book";
import { Fields } from "./review-fields";
import { Glyph } from "./glyph";
import { walletTranslator, walletErrors } from "./wallet-messages";

type Pin = NetworkIdentity & {header_height: string; app_hash: string};
type Member = {participant: string; keys: {suite: string; key_id: string}[]};
type Account = {
    subject: string; state_height: string; present: boolean; balance: string | null;
    reserved_fee: string | null; spend_nonce: string | null; recovery_seq: string | null;
    auth_epoch: string | null; status: "active" | "recovery_pending" | "absent";
    payment_policy: string | null; recovery_commitment: string | null; threshold: number | null;
    participants: number | null; payment_members: Member[] | null; recovery_members: Member[] | null;
    recovery_threshold: number | null; ready_height: string | null; target_digest: string | null;
};
type Transfer = {subject: string; recipient: string; amount: string; expires_at_height: string};
const blank: Transfer = {subject: "", recipient: "", amount: "", expires_at_height: ""};
const call = <T,>(cmd: string, input: object) => invoke<T>(cmd, {input});
const short = (id: string) => id.slice(0, 10) + "…" + id.slice(-8);
const addressPattern = /^[0-9a-f]{96}$/;
function validNumber(value: string) {
    return /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= 18446744073709551615n;
}

function AccountDetails({ account, lang }: { account: Account; lang: Language }) {
    const t = walletTranslator(lang);
    const a = account;
    return <article className="account-details">
        <p className="account-scope">{t(a.status)} · {t("height")} {a.state_height}</p>
        <code className="full-address">{a.subject}</code>
        {a.present && <>
            <h3>{t("authority")}</h3>
            <p className="wallet-hint">{t("scope")}</p>
            <Fields rows={[[t("threshold"), a.threshold === null ? t("registered") : a.threshold + " / " + a.participants],
                [t("epoch"), a.auth_epoch], [t("policy"), a.payment_policy]]} />
            {([["paymentMembers", a.payment_members, a.threshold], ["recoveryMembers", a.recovery_members, a.recovery_threshold]] as const)
                .map(([label, members, threshold]) => members && <details key={label}>
                    <summary>{t(label)} · {threshold} / {members.length}</summary>
                    <p className="wallet-hint">{t("allComponents")}</p>
                    <ol className="wallet-members">{members.map(m => <li key={m.participant}>
                        <span>{t("participant")}</span><code className="full-address">{m.participant}</code>
                        <ul>{m.keys.map(k => <li key={k.key_id}><b>{k.suite}</b><code className="full-address">{k.key_id}</code></li>)}</ul>
                    </li>)}</ol>
                </details>)}
            <details><summary>{t("fields")}</summary><Fields rows={[
                [t("reserved"), a.reserved_fee], [t("nonce"), a.spend_nonce], [t("recoverySeq"), a.recovery_seq],
                [t("recovery"), a.recovery_commitment], [t("ready"), a.ready_height], [t("target"), a.target_digest],
            ]} /></details>
        </>}
    </article>;
}

export function Wallet({ active, lang, openCustody }: {
    active: boolean; lang: Language; openCustody: () => Promise<void>;
}) {
    const t = walletTranslator(lang);
    const [tab, setTab] = useState<"accounts" | "transfers">("accounts");
    const [pin, setPin] = useState<Pin | null>(null);
    const [accounts, setAccounts] = useState<Account[]>([]);
    const [address, setAddress] = useState("");
    const [selected, setSelected] = useState("");
    const [picked, setPicked] = useState<BookEntry | null>(null);
    const [transfer, setTransfer] = useState<Transfer>(blank);
    const [draft, setDraft] = useState("");
    const [error, setError] = useState("");
    const [busy, setBusy] = useState(false);
    const flight = useRef(false);

    async function run(task: () => Promise<void>) {
        if (flight.current) return;
        flight.current = true;
        setBusy(true);
        setError("");
        try {
            await task();
        } catch (e) {
            const code = String(e);
            setError(/^[A-Z_]{1,48}$/.test(code) ? code : "HOST_FAILURE");
        } finally {
            flight.current = false;
            setBusy(false);
        }
    }

    function choosePin() {
        void run(async () => {
            setPin(null);
            setAccounts([]);
            setSelected("");
            setTransfer(blank);
            setDraft("");
            setPin(await call<Pin>("wallet_pin", {language: lang}));
        });
    }

    const wrongNetwork = !!picked && !!pin && !sameNetwork(picked, pin);
    function pick(entry: BookEntry) {
        setPicked(entry);
        setAddress(entry.subject);
        setSelected(pin && sameNetwork(entry, pin) ? entry.subject : "");
    }
    function forget(entry: BookEntry) {
        setPicked(previous => previous?.subject === entry.subject && sameNetwork(previous, entry) ? null : previous);
    }
    function verify() {
        if (!pin || wrongNetwork || !addressPattern.test(address)) return;
        void run(async () => {
            setAccounts(previous => previous.filter(a => a.subject !== address));
            setSelected("");
            setDraft("");
            const account = await call<Account>("wallet_verify", {subject: address, language: lang});
            setAccounts(previous => [...previous, account]);
            setSelected(account.subject);
        });
    }

    function edit(field: keyof Transfer, value: string) {
        setDraft("");
        setError("");
        setTransfer(previous => ({
            ...previous,
            [field]: value,
            ...(field === "subject" && previous.recipient === value ? {recipient: ""} : {}),
        }));
    }

    const current = accounts.find(a => a.subject === selected);
    const sender = accounts.find(a => a.subject === transfer.subject && a.status === "active" && a.threshold !== null);
    const recipient = accounts.find(a => a.subject === transfer.recipient && a.present && a.subject !== transfer.subject);
    const canPrepare = !!pin && !!sender && !!recipient && validNumber(transfer.amount)
        && BigInt(transfer.amount) > 0n && validNumber(transfer.expires_at_height)
        && BigInt(transfer.expires_at_height) >= BigInt(pin.header_height);
    function prepare() {
        if (!canPrepare) return;
        void run(async () => {
            setDraft("");
            const result = await call<{intent_id: string}>("wallet_prepare", transfer);
            setDraft(result.intent_id);
        });
    }

    if (!active) return null;
    const overview = tab === "accounts" ? current : sender;
    const balance = overview?.balance === null || overview?.balance === undefined ? null
        : new Intl.NumberFormat(lang).format(BigInt(overview.balance));
    const task = (next: typeof tab) => { setTab(next); setError(""); };
    return <>
        <div className="intro"><div><h1 id="workspace-title">{t("title")}</h1></div></div>
        <section className="network-sheet" aria-labelledby="network-label">
            <div className="network-top"><h2 id="network-label"><Glyph name={balance === null ? "network" : "wallet"} />
                {t(balance === null ? "network" : "balance")}</h2><span>{t("devnet")}</span></div>
            <div className="network-body"><div>
                {pin && overview && balance !== null ? <>
                    <strong className="portfolio-amount">{balance} <small>{t("units")}</small></strong>
                    <p className="proven-account"><code title={overview.subject}>{short(overview.subject)}</code>
                        <span>{t("height")} {overview.state_height}</span></p>
                </> : <>
                    <strong className="network-name">{pin ? t("pinnedHeight") + " " + pin.header_height : t("noPin")}</strong>
                    {!pin && <p>{t("pinHelp")}</p>}
                </>}
                {pin && <p className="network-reference"><code id="network-id" title={pin.network}>{short(pin.chain_id)}</code>
                    {balance !== null && <span>{t("pinnedHeight")} {pin.header_height}</span>}</p>}
            </div><button type="button" className="pin-button" disabled={busy} onClick={choosePin}>
                {t(pin ? "replacePin" : "loadPin")}</button></div>
            {pin && <details><summary>{t("pinDetails")}</summary><Fields rows={[
                [t("networkName"), pin.network], [t("chain"), pin.chain_id], [t("genesis"), pin.genesis], [t("appHash"), pin.app_hash],
            ]} /></details>}
        </section>
        <nav className="view-tabs wallet-tabs" aria-label={t("tasks")}>
            {(["accounts", "transfers"] as const).map(item =>
                <button type="button" key={item} disabled={busy} aria-pressed={tab === item} onClick={() => task(item)}>{t(item)}</button>)}
        </nav>
        {(busy || error) && <output className="wallet-feedback" role="status">{busy ? t("working") :
            t(walletErrors[error] ?? "failed") + (error === "CANCELLED" ? "" : " · " + error)}</output>}
        {tab === "accounts" ? <div className="wallet-grid">
            <section className="wallet-panel">
                <h2>{t("verifyAccount")}</h2><p className="wallet-hint">{t("addressHelp")}</p>
                <label className="field" htmlFor="wallet-address">{t("address")}</label>
                <textarea id="wallet-address" rows={3} dir="ltr" spellCheck={false} autoComplete="off" maxLength={96}
                    value={address} disabled={busy} aria-describedby="address-format" onChange={e => {setPicked(null); setSelected(""); setAddress(e.target.value);}} />
                <small className="field-hint" id="address-format">{t("addressFormat")}</small>
                {wrongNetwork && <p className="book-error" role="status">{t("selectBookNetwork")}</p>}
                <button type="button" className="primary" onClick={verify} disabled={busy || !pin || wrongNetwork || !addressPattern.test(address)}>{t("openProof")}</button>
                <AddressBook lang={lang} pin={pin} picked={picked} address={address} disabled={busy}
                    verified={accounts.map(a => a.subject)} choose={pick} forget={forget} />
            </section>
            <section className="wallet-panel watch-list" aria-labelledby="watch-label">
                <div className="watch-head"><h2 id="watch-label">{t("watch")}</h2><span>{accounts.length}</span></div>
                {accounts.length === 0 ? <div className="wallet-empty">
                    <Glyph name="account" /><h3>{t("watchEmpty")}</h3><p className="wallet-hint">{t("watchHint")}</p></div>
                    : <><div className="watch-rows">{accounts.map(a =>
                        <button type="button" key={a.subject} onClick={() => {setPicked(null); setSelected(a.subject); setAddress(a.subject);}} aria-pressed={selected === a.subject}
                            title={a.subject} aria-label={a.subject}><code>{short(a.subject)}</code><span>{t(a.status)}</span></button>)}</div>
                    {current && <AccountDetails account={current} lang={lang} />}</>}
            </section>
        </div> : <section className="wallet-panel transfer-panel">
            <div className="watch-head"><h2>{t("transferTitle")}</h2><span>{t("unitInfo")}</span></div>
            <p className="wallet-hint">{t("transferHelp")}</p>
            <div className="transfer-fields">
                {(["subject", "recipient"] as const).map(field => {
                    const options = accounts.filter(a => field === "subject" ? a.status === "active" && a.threshold !== null : a.present && a.subject !== transfer.subject);
                    const label = t(field === "subject" ? "sender" : "recipient");
                    const group = "transfer-" + field;
                    const selected = options.find(a => a.subject === transfer[field]);
                    return <fieldset id={group} className="transfer-accounts" key={field} disabled={busy}>
                        <legend>{label}</legend>
                        {options.length ? <div className="account-options">
                            {options.map(a => <label key={a.subject} title={a.subject}>
                                <input type="radio" name={group} id={group + "-" + a.subject}
                                    value={a.subject} checked={selected?.subject === a.subject}
                                    aria-label={label + " " + a.subject} onChange={() => edit(field, a.subject)} />
                                <code dir="ltr">{short(a.subject)}</code>
                            </label>)}
                        </div> : <p className="field-hint">{t(field === "subject" ? "missingPolicy" : "missingAccount")}</p>}
                        {selected && <textarea id={group + "-selected-address"} className="full-address"
                            aria-label={label} dir="ltr" rows={3} readOnly spellCheck={false} value={selected.subject}
                            onFocus={e => e.currentTarget.select()} />}
                    </fieldset>;
                })}
                {(["amount", "expires_at_height"] as const).map(field =>
                    <label className="field" key={field}>{t(field === "amount" ? "amount" : "expires")}
                        <input id={"transfer-" + field} aria-label={t(field === "amount" ? "amount" : "expires")} disabled={busy} inputMode="numeric" dir="ltr" autoComplete="off" maxLength={20}
                            value={transfer[field]} onChange={e => edit(field, e.target.value)}/>
                    </label>)}
            </div>
            <p className="transfer-fee">{t("fee")} <strong>1</strong> {t("units")}</p>
            <button type="button" className="primary" disabled={busy || !canPrepare} onClick={prepare}>{t("prepare")}</button>
            {draft && <div className="draft-result" role="status"><h3>{t("draft")}</h3>
                <p>{t("intent")}</p><code className="full-address">{draft}</code><p>{t("next")}</p>
                <button type="button" className="secondary" onClick={openCustody}>{t("openSigner")}</button></div>}
        </section>}
    </>;
}
