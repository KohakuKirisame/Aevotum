import { readBoundedFile } from "./read-file.mjs";
import { initialize, limits } from "@aevotum/sdk/node";

const verifier = await initialize();
try {
    const intent = await verifier.inspectIntent(await readBoundedFile(process.argv[2], limits.intentBytes));
    console.log(JSON.stringify({ intentId: Buffer.from(intent.intentId).toString("hex"), exactFee: String(intent.exactFee) }));
} finally {
    verifier.close();
}
