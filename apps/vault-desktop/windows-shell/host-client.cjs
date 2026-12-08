"use strict";

const {spawn} = require("node:child_process");
const {dirname} = require("node:path");
const {TextDecoder} = require("node:util");

const REQUEST_LIMIT = 64 * 1024;
const RESPONSE_LIMIT = 16 * 1024 * 1024;
const MAX_PENDING = 8;
const ERROR_CODE = /^[A-Z][A-Z0-9_]{0,63}$/;
const utf8 = new TextDecoder("utf-8", {fatal: true});

function launchHost(executable, env, onFailure) {
    const child = spawn(executable, [], {
        cwd: dirname(executable), env, windowsHide: true, shell: false,
        stdio: ["pipe", "pipe", "ignore"],
    });
    return new HostClient(child, onFailure);
}

class HostClient {
    constructor(child, onFailure) {
        this.child = child;
        this.onFailure = onFailure;
        this.queue = [];
        this.current = null;
        this.nextId = 1;
        this.closed = false;
        this.header = Buffer.alloc(4);
        this.headerBytes = 0;
        this.body = null;
        this.bodyBytes = 0;

        this.child.stdout.on("data", chunk => this.receive(chunk));
        this.child.stdout.on("error", () => this.fail("HOST_UNAVAILABLE"));
        this.child.stdout.on("end", () => this.fail("HOST_UNAVAILABLE"));
        this.child.stdin.on("error", () => this.fail("HOST_UNAVAILABLE"));
        this.child.on("error", () => this.fail("HOST_UNAVAILABLE"));
        this.child.on("exit", () => this.fail("HOST_UNAVAILABLE"));
    }

    request(scope, command, input, valid = () => true) {
        if (this.closed) return Promise.reject("HOST_UNAVAILABLE");
        if (scope !== "main" && scope !== "custody") return Promise.reject("WINDOW_SCOPE");
        if (this.queue.length + Number(!!this.current) >= MAX_PENDING) return Promise.reject("BUSY");
        if (this.nextId > 0xffffffff) return Promise.reject("RESOURCE_LIMIT");
        const id = this.nextId++;
        const json = JSON.stringify({v: 1, id, command, input});
        const bytes = Buffer.byteLength(json);
        if (bytes > REQUEST_LIMIT) return Promise.reject("RESOURCE_LIMIT");
        const packet = Buffer.alloc(5 + bytes);
        packet.writeUInt32BE(bytes, 0);
        packet[4] = scope === "custody" ? 1 : 0;
        packet.write(json, 5);
        return new Promise((resolve, reject) => {
            this.queue.push({id, scope, command, valid, packet, resolve, reject});
            this.sendNext();
        });
    }

    sendNext() {
        if (this.closed || this.current) return;
        while (this.queue.length) {
            const next = this.queue.shift();
            if (!next.valid()) {
                next.packet.fill(0);
                next.reject("WINDOW_SCOPE");
                continue;
            }
            this.current = next;
            this.child.stdin.write(next.packet, err => {
                next.packet.fill(0);
                if (err) this.fail("HOST_UNAVAILABLE");
            });
            return;
        }
    }

    receive(chunk) {
        if (this.closed) return;
        if (!this.current) return this.fail("HOST_PROTOCOL");
        let offset = 0;
        if (this.headerBytes < 4) {
            const n = Math.min(4 - this.headerBytes, chunk.length);
            chunk.copy(this.header, this.headerBytes, 0, n);
            this.headerBytes += n;
            offset += n;
            if (this.headerBytes < 4) return;
            const size = this.header.readUInt32BE();
            if (size === 0 || size > RESPONSE_LIMIT) return this.fail("HOST_PROTOCOL");
            this.body = Buffer.alloc(size);
        }
        if (chunk.length - offset > this.body.length - this.bodyBytes) return this.fail("HOST_PROTOCOL");
        this.bodyBytes += chunk.copy(this.body, this.bodyBytes, offset);
        if (this.bodyBytes !== this.body.length) return;
        let reply;
        try { reply = JSON.parse(utf8.decode(this.body)); }
        catch { return this.fail("HOST_PROTOCOL"); }
        if (!reply || typeof reply !== "object" || Object.keys(reply).length !== 4 || reply.v !== 1 || reply.id !== this.current.id || typeof reply.ok !== "boolean" ||
            (reply.ok ? !Object.hasOwn(reply, "value") || Object.hasOwn(reply, "error") :
                typeof reply.error !== "string" || !ERROR_CODE.test(reply.error) || Object.hasOwn(reply, "value"))) {
            return this.fail("HOST_PROTOCOL");
        }
        const done = this.current;
        this.current = null;
        this.headerBytes = 0;
        this.body = null;
        this.bodyBytes = 0;
        if (!done.valid()) done.reject("WINDOW_SCOPE");
        else if (reply.ok) done.resolve(reply.value);
        else done.reject(reply.error);
        this.sendNext();
    }

    finish() {
        if (this.closed || this.current || this.queue.length) return Promise.reject("BUSY");
        this.closed = true;
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {this.child.kill(); reject("HOST_UNAVAILABLE");}, 3000);
            this.child.once("exit", code => {
                clearTimeout(timer);
                if (code === 0) resolve();
                else reject("HOST_FAILURE");
            });
            this.child.stdin.end();
        });
    }

    stop(reason = "HOST_UNAVAILABLE") {
        if (this.closed) return;
        this.closed = true;
        this.current?.reject(reason);
        for (const waiting of this.queue) {
            waiting.packet.fill(0);
            waiting.reject(reason);
        }
        this.queue = [];
        this.current = null;
        this.body = null;
        this.child.stdin.destroy();
        this.child.kill();
    }

    fail(reason) {
        if (this.closed) return;
        this.stop(reason);
        this.onFailure(reason);
    }
}

module.exports = {HostClient, launchHost};
