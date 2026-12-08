import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { invoke, isNativeDesktop } from "./bridge";
import { translator } from "./messages";
import { languages, resolveLanguage, type Language } from "./locales";

const themes = ["system", "light", "dark"] as const;
const choices = ["system", ...languages] as const;
export type Theme = (typeof themes)[number];
export type LanguageChoice = "system" | Language;

function read<T extends string>(
    key: string,
    values: readonly T[],
    fallback: T,
): T {
    try {
        const value = localStorage.getItem("vault." + key);
        if (values.includes(value as T)) return value as T;
    } catch {
        /* Preferences can remain session-only. */
    }
    return fallback;
}
function store(key: string, value: string): boolean {
    try {
        localStorage.setItem("vault." + key, value);
        return true;
    } catch {
        return false;
    }
}
function systemLanguage(): Language {
    return resolveLanguage(navigator.languages.length ? navigator.languages : [navigator.language]);
}
export function usePreferences() {
    const [theme, setTheme] = useState<Theme>(() =>
        read("theme", themes, "system"),
    );
    const [choice, setChoice] = useState<LanguageChoice>(() =>
        read("language", choices, "system"),
    );
    const [automatic, setAutomatic] = useState(systemLanguage);
    const lang = choice === "system" ? automatic : choice;
    useEffect(() => {
        const update = () => setAutomatic(systemLanguage());
        window.addEventListener("languagechange", update);
        return () => window.removeEventListener("languagechange", update);
    }, []);
    const channel = useRef<BroadcastChannel | null>(null);
    useEffect(() => {
        function refresh(key: string | null, resetMissing: boolean) {
            if (key === null || key === "vault.theme") {
                setTheme(current => read("theme", themes, resetMissing ? "system" : current));
            }
            if (key === null || key === "vault.language") {
                setChoice(current => read("language", choices, resetMissing ? "system" : current));
            }
        }
        const storageChanged = (event: StorageEvent) => refresh(event.key, true);
        const resumed = () => refresh(null, false);
        const visible = () => { if (!document.hidden) resumed(); };
        window.addEventListener("storage", storageChanged);
        window.addEventListener("focus", resumed);
        window.addEventListener("pageshow", resumed);
        document.addEventListener("visibilitychange", visible);
        const bus = typeof window.BroadcastChannel === "function"
            ? new window.BroadcastChannel("aevotum-vault-display-v1") : null;
        channel.current = bus;
        // The channel is a wake-up signal for durable preferences. A delayed
        // signal must never write an older value over the latest user choice.
        if (bus) bus.onmessage = ({data}) => {
            if (data?.key === "language" && choices.includes(data.value)) {
                setChoice(data.persisted ? read("language", choices, data.value) : data.value);
            }
            if (data?.key === "theme" && themes.includes(data.value)) {
                setTheme(data.persisted ? read("theme", themes, data.value) : data.value);
            }
        };
        // A preference can change between the initial render and subscription.
        resumed();
        return () => {
            window.removeEventListener("storage", storageChanged);
            window.removeEventListener("focus", resumed);
            window.removeEventListener("pageshow", resumed);
            document.removeEventListener("visibilitychange", visible);
            channel.current = null;
            bus?.close();
        };
    }, []);
    useLayoutEffect(() => {
        document.documentElement.lang = lang;
        document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
        document.documentElement.dataset.theme = theme;
    }, [lang, theme]);
    useEffect(() => {
        if (isNativeDesktop())
            invoke("set_appearance", { input: { theme } }).catch(() => {
                /* The document's own color scheme also follows the preference. */
            });
    }, [theme]);
    function changeTheme(value: Theme) {
        const persisted = store("theme", value);
        channel.current?.postMessage({key:"theme",value,persisted});
        setTheme(value);
    }
    function changeLanguage(value: LanguageChoice) {
        const persisted = store("language", value);
        channel.current?.postMessage({key:"language",value,persisted});
        setChoice(value);
    }
    return {
        theme,
        choice,
        lang,
        t: translator(lang),
        changeTheme,
        changeLanguage,
    };
}
