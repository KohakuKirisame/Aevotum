import { useEffect, useLayoutEffect, useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { type Language, translator } from "./messages";

const themes = ["system", "light", "dark"] as const;
const languages = ["system", "en", "zh-Hans", "zh-Hant"] as const;
export type Theme = (typeof themes)[number];
export type LanguageChoice = (typeof languages)[number];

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
    for (const language of navigator.languages) {
        if (/^zh(-|$)/i.test(language)) {
            return /(?:^|[-_])(Hant|TW|HK|MO)(?:$|[-_])/i.test(language)
                ? "zh-Hant"
                : "zh-Hans";
        }
        if (/^en(-|$)/i.test(language)) return "en";
    }
    return "en";
}
export function usePreferences() {
    const [theme, setTheme] = useState<Theme>(() =>
        read("theme", themes, "system"),
    );
    const [choice, setChoice] = useState<LanguageChoice>(() =>
        read("language", languages, "system"),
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
            if (event.key === "vault.language" || event.key === null) setChoice(read("language", languages, "system"));
        };
        window.addEventListener("storage", sync);
        return () => window.removeEventListener("storage", sync);
    }, []);
    useLayoutEffect(() => {
        document.documentElement.lang = lang;
        document.documentElement.dataset.theme = theme;
    }, [lang, theme]);
    useEffect(() => {
        if (isTauri())
            invoke("set_appearance", { input: { theme } }).catch(() => {
                /* The document's own color scheme also follows the preference. */
            });
    }, [theme]);
    function changeTheme(value: Theme) {
        store("theme", value);
        setTheme(value);
    }
    function changeLanguage(value: LanguageChoice) {
        store("language", value);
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
