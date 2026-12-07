import { readFile } from "node:fs/promises";
import { initialize } from "@aevotum/sdk/node";

const verifier = await initialize();
try {
    const intent = await verifier.inspectIntent(await readFile(process.argv[2]));
    console.log(JSON.stringify({ intentId: Buffer.from(intent.intentId).toString("hex"), exactFee: String(intent.exactFee) }));
} finally {
    verifier.close();
}
