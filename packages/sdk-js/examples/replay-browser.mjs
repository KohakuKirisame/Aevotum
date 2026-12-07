import { initialize, limits } from "../dist/browser.js";
import { checkpointFromText } from "./checkpoint.mjs";

const field = id => document.getElementById(id);
const language = new URL(location.href).searchParams.get("lang") ?? navigator.language;
const chinese = language.toLowerCase().startsWith("zh");
const text = (en, zh) => chinese ? zh : en;
if (chinese) {
    document.documentElement.lang = "zh-Hans";
    document.title = "核验本地证据 · Aevotum";
    for (const element of document.querySelectorAll("[data-zh]")) element.textContent = element.dataset.zh;
}
let active, saved;
let comparisonId = 0;
function reset() {
    active?.abort();
    active = saved = undefined;
    comparisonId++;
    field("outcome").textContent = field("comparison").textContent = field("report").textContent = "";
    field("save").disabled = field("archive").disabled = field("cancel").disabled = true;
    field("archive").value = "";
    field("details").hidden = true;
}
field("verify").addEventListener("input", reset);
field("cancel").onclick = () => active?.abort();
field("verify").onsubmit = async event => {
    event.preventDefault();
    reset();
    const job = active = new AbortController();
    try {
        const bundle = field("bundle").files[0];
        if (!bundle || bundle.size > limits.evidenceBytes) throw new Error(text("Select a bundle within the input limit.", "请选择大小在上限内的证据包。"));
        let checkpoint;
        try {
            checkpoint = checkpointFromText(...["anchor", "count", "height", "digest"].map(id => field(id).value.trim()));
        } catch { throw new Error(text("Check the two 48-byte hex digests and unsigned decimal integers.", "请核对两个 48 字节十六进制摘要和无符号十进制整数。")); }
        field("cancel").disabled = false;
        field("outcome").textContent = text("Verifying…", "正在核验…");
        const verifier = await initialize();
        if (job.signal.aborted) throw job.signal.reason;
        const bytes = new Uint8Array(await bundle.arrayBuffer());
        const report = await verifier.verifyEvidence(bytes, checkpoint, {signal:job.signal});
        if (active !== job || job.signal.aborted) return;
        saved = new TextEncoder().encode(JSON.stringify(report));
        field("report").textContent = JSON.stringify(report, null, 2);
        field("details").hidden = false;
        field("save").disabled = field("archive").disabled = false;
        field("outcome").textContent = report.outcome === "verified"
            ? text("Verified through local height ", "已核验至本地高度 ") + BigInt(report.as_of_height).toString()
            : text("Rejected · ", "已拒绝 · ") + report.error.stage + "/" + report.error.code;
    } catch (error) {
        if (active === job) field("outcome").textContent = job.signal.aborted ? text("Cancelled", "已取消") : error.message;
    } finally { if (active === job) field("cancel").disabled = true; }
};
field("save").onclick = () => {
    if (!saved) return;
    const url = URL.createObjectURL(new Blob([saved], {type:"application/json"}));
    const a = document.createElement("a");
    a.href = url; a.download = "verification-report-v1.json"; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
};
field("archive").onchange = async () => {
    const id = ++comparisonId, expected = saved, file = field("archive").files[0];
    field("comparison").textContent = "";
    if (!expected || !file) return;
    try {
        const bytes = file.size === expected.length ? new Uint8Array(await file.arrayBuffer()) : null;
        if (id !== comparisonId) return;
        const exact = bytes !== null && bytes.every((value, i) => value === expected[i]);
        field("comparison").textContent = exact ? text("Exact match", "逐字节一致") : text("Reports differ", "报告内容不同");
    } catch { if (id === comparisonId) field("comparison").textContent = text("Could not read the file.", "无法读取文件。"); }
};
