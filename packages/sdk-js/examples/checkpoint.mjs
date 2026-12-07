// Read independently recorded checkpoint text without coercing protocol integers to Number.
export function checkpointFromText(anchor, count, height, end) {
    function digest(text) {
        if (!/^[0-9a-f]{96}$/i.test(text) || text.length !== 96) throw new Error("Enter a 48-byte hex digest.");
        return Uint8Array.from(text.match(/../g), pair => parseInt(pair, 16));
    }
    function u64(text) {
        if (!/^(0|[1-9][0-9]{0,19})$/.test(text) || /[^0-9]/.test(text)) throw new Error("Enter a decimal unsigned integer.");
        const value = BigInt(text);
        if (value > 0xffffffffffffffffn) throw new Error("Checkpoint integer exceeds u64.");
        return value;
    }
    return {trustedGenesis:digest(anchor), eventCount:u64(count), height:u64(height), executionDigest:digest(end)};
}
