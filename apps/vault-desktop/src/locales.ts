import en from "./locales/en.json";
import zhHans from "./locales/zh-Hans.json";
import zhHant from "./locales/zh-Hant.json";
import fr from "./locales/fr.json";
import de from "./locales/de.json";
import ru from "./locales/ru.json";
import ja from "./locales/ja.json";
import ar from "./locales/ar.json";
import es from "./locales/es.json";
import ko from "./locales/ko.json";
import nl from "./locales/nl.json";
import da from "./locales/da.json";
import nb from "./locales/nb.json";
import sv from "./locales/sv.json";
import fi from "./locales/fi.json";
import it from "./locales/it.json";
import uk from "./locales/uk.json";

export const languageNames = {
    "en": "English",
    "zh-Hans": "简体中文",
    "zh-Hant": "繁體中文",
    "fr": "Français",
    "de": "Deutsch",
    "ru": "Русский",
    "ja": "日本語",
    "ar": "العربية",
    "es": "Español",
    "ko": "한국어",
    "nl": "Nederlands",
    "da": "Dansk",
    "nb": "Norsk bokmål",
    "sv": "Svenska",
    "fi": "Suomi",
    "it": "Italiano",
    "uk": "Українська",
} as const;
export type Language = keyof typeof languageNames;
export const languages = Object.keys(languageNames) as Language[];
export const catalogs: Record<Language, typeof en> = {
    "en": en,
    "zh-Hans": zhHans,
    "zh-Hant": zhHant,
    "fr": fr,
    "de": de,
    "ru": ru,
    "ja": ja,
    "ar": ar,
    "es": es,
    "ko": ko,
    "nl": nl,
    "da": da,
    "nb": nb,
    "sv": sv,
    "fi": fi,
    "it": it,
    "uk": uk,
};

export function resolveLanguage(preferred: readonly string[]): Language {
    for (const tag of preferred) {
        try {
            const locale = new Intl.Locale(tag.replaceAll("_", "-"));
            if (locale.language === "zh") return locale.maximize().script === "Hant" ? "zh-Hant" : "zh-Hans";
            if (locale.language === "no") return "nb";
            if (languages.includes(locale.language as Language)) return locale.language as Language;
        } catch { /* Continue with the next system preference. */ }
    }
    return "en";
}
