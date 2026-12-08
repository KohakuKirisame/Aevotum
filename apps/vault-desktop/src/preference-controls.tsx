import { languages, languageNames } from "./locales";
import type { Theme, LanguageChoice, usePreferences } from "./preferences";

export function PreferenceControls({settings, className}: {settings:ReturnType<typeof usePreferences>;className:string}) {
    const {t,theme,choice,changeLanguage,changeTheme}=settings;
    return (
        <div className={className}>
            <label className="preference">
                <span>{t("theme")}</span>
                <select id="theme" value={theme} onChange={e => changeTheme(e.target.value as Theme)}>
                    {(["system", "light", "dark"] as const).map(v => <option key={v} value={v}>{t(v)}</option>)}
                </select>
            </label>
            <label className="preference">
                <span>{t("locale")}</span>
                <select id="language" value={choice} onChange={e => changeLanguage(e.target.value as LanguageChoice)}>
                    <option value="system">{t("system")}</option>
                    {languages.map(code => <option key={code} lang={code} value={code}>{languageNames[code]}</option>)}
                </select>
            </label>
        </div>
    );
}
