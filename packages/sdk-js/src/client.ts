import { limits, VerificationError } from "./api.js";
import type { Checkpoint, IntentView, SignatureInput, VerificationReport, Verifier, VerifyOptions } from "./api.js";
import { anchored, commitment, evidence, inputSize, intent, signature, snapshot } from "./inputs.js";
import type { Operation, Port, Reply, Request, Result, Spawn } from "./messages.js";

interface Job {
    request: Request;
    transfer: ArrayBuffer[];
    size: number;
    resolve(value: Result): void;
    reject(error: VerificationError): void;
    removeAbort(): void;
}
const aborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, "aborted")!.get!;

class Client implements Verifier {
    private port?: Port;
    private generation = 0;
    private ready = false;
    private closed = false;
    private nextId = 0n;
    private retiring: Promise<void> | undefined;
    private startupTimer: ReturnType<typeof setTimeout> | undefined;
    private active: Job | undefined;
    private queue: Job[] = [];
    private bytes = 0;
    private initialized: (() => void) | undefined;
    private initFailed: ((error: VerificationError) => void) | undefined;

    constructor(private spawn: Spawn, private onClose: (retired?: Promise<void>) => void) {}

    open(): Promise<Verifier> {
        return new Promise((resolve, reject) => {
            this.initialized = () => resolve(Object.freeze({
                inspectIntent: this.inspectIntent.bind(this), verifySignature: this.verifySignature.bind(this),
                verifyEvidence: this.verifyEvidence.bind(this), checkpointCommitment: this.checkpointCommitment.bind(this),
                verifyAnchoredEvidence: this.verifyAnchoredEvidence.bind(this), close: this.close.bind(this),
            }));
            this.initFailed = reject;
            this.launch();
        });
    }

    private launch(): void {
        const generation = ++this.generation;
        this.startupTimer = setTimeout(() => {
            if (generation === this.generation) this.stop(new VerificationError("host", "WORKER_TIMEOUT"));
        }, 30000);
        try {
            this.port = this.spawn(reply => {
                if (generation === this.generation) this.receive(reply);
            }, () => {
                if (generation === this.generation) this.stop(new VerificationError("host", "WORKER_UNAVAILABLE"));
            });
        } catch {
            this.stop(new VerificationError("host", "WORKER_UNAVAILABLE"));
        }
    }

    private receive(reply: Reply): void {
        if (reply.kind === "unavailable") {
            this.stop(new VerificationError(reply.error.stage, reply.error.code));
            return;
        }
        if (reply.kind === "ready") {
            clearTimeout(this.startupTimer);
            this.ready = true;
            this.initialized?.();
            this.initialized = this.initFailed = undefined;
        } else {
            const job = this.active;
            if (!job || job.request.request_id !== reply.request_id) return;
            this.active = undefined;
            this.release(job);
            if (reply.kind === "result") job.resolve(reply.value);
            else job.reject(new VerificationError(reply.error.stage, reply.error.code));
        }
        this.pump();
    }

    private pump(): void {
        if (this.closed || this.active || this.retiring) return;
        if (!this.queue.length) {
            this.port?.busy?.(false);
            return;
        }
        if (!this.port) this.launch();
        if (!this.ready || !this.port) return;
        const job = this.queue.shift()!;
        this.active = job;
        try {
            this.port.busy?.(true);
            this.port.send(job.request, job.transfer);
        } catch {
            this.stop(new VerificationError("host", "WORKER_UNAVAILABLE"));
        }
    }

    private release(job: Job): void {
        this.bytes -= job.size;
        job.removeAbort();
    }

    private resetWorker(): void {
        ++this.generation;
        this.ready = false;
        clearTimeout(this.startupTimer);
        const ended = this.port?.terminate();
        if (ended) {
            this.retiring = ended;
            void ended.then(() => {
                this.retiring = undefined;
                this.pump();
            }, () => this.stop(new VerificationError("host", "WORKER_UNAVAILABLE")));
        }
        delete this.port;
    }

    private cancel(job: Job): void {
        if (this.active === job) {
            this.active = undefined;
            this.resetWorker();
        } else {
            const index = this.queue.indexOf(job);
            if (index < 0) return;
            this.queue.splice(index, 1);
        }
        this.release(job);
        job.reject(new VerificationError("lifecycle", "CANCELLED"));
        this.pump();
    }

    private stop(error: VerificationError): void {
        if (this.closed) return;
        this.closed = true;
        this.resetWorker();
        this.onClose(this.retiring);
        this.initFailed?.(error);
        this.initialized = this.initFailed = undefined;
        const pending = this.queue.splice(0);
        if (this.active) pending.push(this.active);
        this.active = undefined;
        for (const job of pending) {
            this.release(job);
            job.reject(error);
        }
    }

    close(): void { this.stop(new VerificationError("lifecycle", "CLOSED")); }

    private submit<T extends Result>(prepare: () => Operation, options?: VerifyOptions): Promise<T> {
        return new Promise((resolve, reject) => {
            try {
                const signal = options?.signal;
                if (signal !== undefined && aborted.call(signal)) throw new VerificationError("lifecycle", "CANCELLED");
                const op = prepare();
                // Read caller properties before admission, then operate only on ordinary views.
                if (this.closed) throw new VerificationError("lifecycle", "CLOSED");
                if (signal !== undefined && aborted.call(signal)) throw new VerificationError("lifecycle", "CANCELLED");
                if (this.queue.length + Number(!!this.active) >= limits.concurrent + limits.queued)
                    throw new VerificationError("resource", "QUEUE_FULL");
                const size = inputSize(op);
                if (this.bytes + size > limits.pendingBytes) throw new VerificationError("resource", "QUEUE_BYTES");
                const transfer = snapshot(op);
                const job: Job = { request: { request_id: ++this.nextId, operation: op }, transfer, size,
                    resolve: value => resolve(value as T), reject, removeAbort: () => {} };
                if (signal !== undefined) {
                    const abort = () => this.cancel(job);
                    EventTarget.prototype.addEventListener.call(signal, "abort", abort, { once: true });
                    job.removeAbort = () => EventTarget.prototype.removeEventListener.call(signal, "abort", abort);
                }
                this.bytes += size;
                this.queue.push(job);
                this.pump();
            } catch (error) {
                reject(error instanceof VerificationError ? error : new VerificationError("boundary", "INVALID_ARGUMENT"));
            }
        });
    }

    inspectIntent(bytes: Uint8Array, options?: VerifyOptions): Promise<IntentView> {
        return this.submit(() => intent(bytes), options);
    }
    verifySignature(input: SignatureInput, options?: VerifyOptions): Promise<true> {
        return this.submit(() => signature(input), options);
    }
    checkpointCommitment(descriptor: string, options?: VerifyOptions): Promise<Uint8Array> {
        return this.submit(() => commitment(descriptor), options);
    }
    verifyAnchoredEvidence(bytes: Uint8Array, descriptor: string, pin: Uint8Array, options?: VerifyOptions): Promise<VerificationReport> {
        return this.submit(() => anchored(bytes, descriptor, pin), options);
    }
    verifyEvidence(bytes: Uint8Array, checkpoint: Checkpoint, options?: VerifyOptions): Promise<VerificationReport> {
        return this.submit(() => evidence(bytes, checkpoint), options);
    }
}

export function createInitializer(spawn: Spawn): () => Promise<Verifier> {
    let current: Promise<Verifier> | undefined;
    let retiring: Promise<void> | undefined;
    return function initialize() {
        if (!current) {
            const open = () => new Client(spawn, ended => { retiring = ended; current = undefined; }).open();
            const instance = retiring ? retiring.then(open) : open();
            current = instance;
            void instance.catch(() => { if (current === instance) current = undefined; });
        }
        return current;
    };
}
