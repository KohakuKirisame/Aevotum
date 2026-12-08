import { catalogs, type Language } from "./locales";

export type ReviewLines = (string | {label: string})[][];
export function renderReview(lines: ReviewLines | undefined, original: string, lang: Language): string {
    if (!lines) return original;
    const data: Record<string, Record<string, string>> = catalogs[lang];
    return lines.map(line => line.map(part => {
        if (typeof part === "string") {
            return lang === "ar" && /^[\da-zA-Z:-]{16,}$/.test(part) ? "\u2066" + part + "\u2069" : part;
        }
        const [section, key] = part.label.split(".");
        return data[section][key];
    }).join("")).join("\n");
}
