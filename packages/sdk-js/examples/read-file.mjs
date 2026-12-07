import { open } from "node:fs/promises";

// A fixed-size read and an EOF probe also bound work if the selected file changes.
export async function readBoundedFile(path, limit) {
    const file = await open(path, "r");
    try {
        const stat = await file.stat();
        const size = stat.size;
        if (!stat.isFile() || size > limit) throw new Error("Select a regular file within the input limit.");
        const bytes = new Uint8Array(size);
        let at = 0;
        while (at < size) {
            const {bytesRead} = await file.read(bytes, at, size - at, at);
            if (!bytesRead) throw new Error("Input length changed during reading.");
            at += bytesRead;
        }
        const tail = await file.read(new Uint8Array(1), 0, 1, at);
        if (tail.bytesRead) throw new Error("Input length changed during reading.");
        return bytes;
    } finally { await file.close(); }
}
