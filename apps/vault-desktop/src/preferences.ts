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
function store(key: string, value: string) {
    try {
        localStorage.setItem("vault." + key, value);
    } catch {
        /* Private sessions still work. */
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
    useEffect(() => {
        const sync = (event: StorageEvent) => {
            if (event.key === "vault.theme" || event.key === null) setTheme(read("theme", themes, "system"));
            if (event.key === "vault.language" || event.key === null) setChoice(read("language", choices, "system"));
        };
        window.addEventListener("storage", sync);
        return () => window.removeEventListener("storage", sync);
    }, []);
    const channel = useRef<BroadcastChannel | null>(null);
    useEffect(() => {
        if (typeof window.BroadcastChannel !== "function") return;
        const bus = new window.BroadcastChannel("aevotum-vault-display-v1");
        channel.current = bus;
        bus.onmessage = ({data}) => {
            if (data?.key === "language" && choices.includes(data.value)) {
                store("language",data.value); setChoice(data.value);
            }
            if (data?.key === "theme" && themes.includes(data.value)) {
                store("theme",data.value); setTheme(data.value);
            }
        };
        return () => {channel.current=null;bus.close();};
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
        store("theme", value);
        channel.current?.postMessage({key:"theme",value});
        setTheme(value);
    }
    function changeLanguage(value: LanguageChoice) {
        store("language", value);
        channel.current?.postMessage({key:"language",value});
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
