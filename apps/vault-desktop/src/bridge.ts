import { invoke as tauriInvoke, isTauri } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";

type Role = "main" | "custody";
declare global {
    interface Window {
        vaultDesktop?: {
            readonly role: Role;
            readonly invoke: (command: string, input: object) => Promise<unknown>;
        };
    }
}

export function desktopRole(): Role {
    return window.vaultDesktop?.role ?? (getCurrentWindow().label === "custody" ? "custody" : "main");
}

export function isNativeDesktop(): boolean {
    return !!window.vaultDesktop || isTauri();
}

export function invoke<T>(command: string, args: {input?: object} = {}): Promise<T> {
    if (window.vaultDesktop) return window.vaultDesktop.invoke(command, args.input ?? {}) as Promise<T>;
    return tauriInvoke<T>(command, args);
}
