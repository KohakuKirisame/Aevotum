// Read the view's internal slots. User-defined length, iterator and species properties
// are never used to size or copy a protocol input.
const typed = Object.getPrototypeOf(Uint8Array.prototype);
const getter = key => Object.getOwnPropertyDescriptor(typed, key).get;
const brand = getter(Symbol.toStringTag);
const buffer = getter("buffer");
const offset = getter("byteOffset");
const length = getter("byteLength");
const bufferLength = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get;
const values = typed.values;

export function byteLength(value) {
    try {
        if (brand.call(value) !== "Uint8Array") return -1;
        bufferLength.call(buffer.call(value)); // Exclude shared memory.
        values.call(value); // Reject a detached or out-of-bounds view, including length zero.
        return length.call(value);
    } catch {
        return -1;
    }
}

export function byteView(value) {
    return new Uint8Array(buffer.call(value), offset.call(value), length.call(value));
}

export function copySource(value, memory) {
    const view = byteView(value);
    // Rust allocation can grow this instance's memory and detach the caller's view.
    return view.buffer === memory.buffer ? new Uint8Array(view) : view;
}

export function failure(stage, code) {
    return Object.assign(new Error(stage + "/" + code), { stage, code });
}

export function intentView(canonical, id, diagnosticJson, validFromHeight, expiresAtHeight, exactFee) {
    return { canonical: canonical.slice(), intentId: id.slice(), diagnosticJson, validFromHeight, expiresAtHeight, exactFee };
}
