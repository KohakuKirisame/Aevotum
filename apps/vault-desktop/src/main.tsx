import { useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import mark from "./mark.png";
import "./style.css";

type Kind = "evidence" | "request";
type Selection = { id: string; kind: Kind; bytes: string; name: string };
type Checkpoint = { trusted_genesis: string; expected_endpoint: string };
type EvidenceReport = {
  outcome: "verified" | "rejected"; as_of_height: string | null; input_digest: string | null;
  checks: Record<string, string>; error: {stage: string; code: string} | null;
};
type Review = { kind: "evidence"; request_id: string; report: string } |
  { kind: "request"; request_id: string; exchange_id: string; intent_id: string; review: string };
const empty: Checkpoint = {trusted_genesis: "", expected_endpoint: ""};
const call = <T,>(name: string, input: object) => invoke<T>(name, {input});
const feedback: Record<string, string> = {
  CANCELLED: "File selection cancelled.", FILE_SCOPE: "Choose a local file of the selected type.",
  FILE_IO: "The selected file could not be opened as a regular file.", RESOURCE_LIMIT: "The input exceeds the allowed size.",
  FILE_EXISTS: "A file already exists at that location. Choose a new name.", EXPORT_IO: "The report could not be saved.",
  INVALID_CHECKPOINT: "The checkpoint needs a valid genesis digest and expected endpoint.",
  STALE_REQUEST: "The input changed. Run the review again.", BUSY: "A native operation is still running.",
  REQUEST_MISMATCH: "The request fingerprint or review did not match.", EVIDENCE_REJECTED: "The request history failed verification.",
};
function Results({result}: {result: Review}) {
  if (result.kind === "request") return <section className="result"><p className="eyebrow">REQUEST REVIEW</p>
    <h2>Signing request inspected</h2><pre>{result.review}</pre><details><summary>Exchange fingerprint</summary><code>{result.exchange_id}</code></details></section>;
  const report: EvidenceReport = JSON.parse(result.report);
  return <section className="result" aria-label="Verification result"><p className="eyebrow">VERIFICATION REPORT V1</p>
    <h2>{report.outcome === "verified" ? "Verified at height " + report.as_of_height : "Evidence rejected"}</h2>
    {report.error && <p className="reason">{report.error.stage} · {report.error.code}</p>}
    <dl className="checks">{Object.entries(report.checks).map(([name, status]) =>
      <div key={name}><dt>{name.replaceAll("_", " ")}</dt><dd data-status={status}>{status.replaceAll("_", " ")}</dd></div>)}</dl>
    <p className="hint">The checkpoint identifies a local history. Its freshness is unknown.</p>
    <details><summary>View report JSON</summary><pre>{JSON.stringify(report, null, 2)}</pre></details></section>;
}
function Vault() {
  const [kind, setKind] = useState<Kind>("evidence");
  const [file, setFile] = useState<Selection | null>(null);
  const [checkpoint, setCheckpoint] = useState<Checkpoint>(empty);
  const [result, setResult] = useState<Review | null>(null);
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState("");
  const revision = useRef(0);
  function reset() { revision.current++; setResult(null); setStatus(""); setBusy(""); }
  async function run(label: string, task: () => Promise<() => void>) {
    const ticket = ++revision.current;
    setBusy(label); setStatus("");
    try { const apply = await task(); if (revision.current === ticket) apply(); }
    catch (e) { if (revision.current === ticket) {
      const code = String(e);
      setStatus(feedback[code] ?? (/^[A-Z_]{1,48}$/.test(code) ? "Native operation rejected (" + code + ")." : "The native operation was rejected."));
    } }
    finally { if (revision.current === ticket) setBusy(""); }
  }
  function changeKind(next: Kind) { reset(); setKind(next); setFile(null); }
  function choose() {
    setFile(null); setResult(null);
    void run("Opening file…", async () => { const selected = await call<Selection>("select_input", {kind}); return () => setFile(selected); });
  }
  function chooseCheckpoint() {
    setResult(null); setCheckpoint(empty);
    void run("Opening checkpoint…", async () => { const c = await call<Checkpoint>("select_checkpoint", {}); return () => setCheckpoint(c); });
  }
  function edit(key: keyof Checkpoint, value: string) { reset(); setCheckpoint({...checkpoint, [key]: value}); }
  function review() {
    if (!file) return;
    setResult(null);
    void run("Checking locally…", async () => { const r = await call<Review>("review_input", {id: file.id, checkpoint}); return () => setResult(r); });
  }
  function save() {
    if (result?.kind !== "evidence") return;
    void run("Saving report…", async () => { await call("export_report", {request_id: result.request_id}); return () => setStatus("Report saved."); });
  }
  const duringDialog = !!busy && busy !== "Checking locally…";
  return <><header><div className="brand"><img src={mark} alt="" width="34" height="34"/><span>Aevotum</span></div><span className="product">Vault Desktop</span>
    <span className="mode"><i/>Read-only</span></header>
    <main><div className="intro"><p className="eyebrow">OFFLINE VERIFICATION</p><h1>Review workspace</h1>
    <p>Inspect a local file against a checkpoint you trust.</p></div>
    <div className="work"><section className="panel"><div className="section-title"><h2>Source file</h2></div>
    <div className="types" role="group" aria-label="Input type">{(["evidence", "request"] as const).map(k =>
      <button key={k} aria-pressed={kind===k} disabled={duringDialog} onClick={() => changeKind(k)}>{k==="evidence" ? "Evidence bundle" : "Signing request"}</button>)}</div>
    <div className="file"><span className="file-icon" aria-hidden="true">▤</span><div><strong>{file?.name ?? "Select a file"}</strong>
    <small>{file ? file.bytes+" bytes" : kind==="evidence" ? "Local replay evidence  ·  .evidence" : "Vault signing request  ·  .avreq"}</small></div>
    <button className="outline" disabled={duringDialog} onClick={choose}>{file ? "Replace…" : "Browse…"}</button></div>
    <div className="section-title context"><h2>Trusted checkpoint</h2><button className="link" disabled={duringDialog} onClick={chooseCheckpoint}>Load JSON…</button></div>
    <p className="hint">Use the genesis and endpoint from an independent record.</p>
    <label htmlFor="genesis">Genesis digest</label><input id="genesis" spellCheck={false} autoComplete="off" maxLength={96} disabled={duringDialog} value={checkpoint.trusted_genesis} placeholder="96 lowercase hexadecimal characters" onChange={e => edit("trusted_genesis",e.target.value)}/>
    <label htmlFor="endpoint">Expected endpoint</label><input id="endpoint" spellCheck={false} autoComplete="off" maxLength={138} disabled={duringDialog} value={checkpoint.expected_endpoint} placeholder="event count : height : execution digest" onChange={e => edit("expected_endpoint",e.target.value)}/>
    <div className="actions"><button className="primary" disabled={!!busy || !file || !checkpoint.trusted_genesis || !checkpoint.expected_endpoint} onClick={review}>{kind === "evidence" ? "Verify evidence" : "Inspect request"} <span aria-hidden="true">→</span></button>
    {result?.kind==="evidence" && <button className="outline" disabled={!!busy} onClick={save}>Export report…</button>}</div>
    <output aria-live="polite">{busy || status}</output></section>
    <aside><div className="folio" aria-hidden="true"><div/><div/><div><img src={mark} alt=""/></div></div><p className="eyebrow">VERIFICATION SCOPE</p>
    <h2>{kind==="evidence" ? "Local replay" : "Request review"}</h2><p>{kind==="evidence" ? "Replay the recorded operations and compare the resulting history with your expected endpoint." : "Reconstruct the request, its intent and its authorization context before handing it to a signer."}</p>
    <dl><div><dt>Execution</dt><dd>Offline</dd></div><div><dt>Key access</dt><dd>None</dd></div><div><dt>Output</dt><dd>{kind==="evidence" ? "Report v1" : "Review text"}</dd></div></dl></aside></div>
    {result && <Results result={result}/>}</main></>;
}
createRoot(document.getElementById("root")!).render(<Vault/>);
