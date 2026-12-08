"""Check the offline Vault catalogs independently of the TypeScript and native loaders."""
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
LANGUAGES = {"en", "zh-Hans", "zh-Hant", "fr", "de", "ru", "ja", "ar", "es",
             "ko", "nl", "da", "nb", "sv", "fi", "it", "uk"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate translation key: {key}")
        result[key] = value
    return result


def check():
    directory = ROOT / "apps/vault-desktop/src/locales"
    catalogs = {p.stem: json.loads(p.read_bytes(), object_pairs_hook=unique) for p in directory.glob("*.json")}
    if set(catalogs) != LANGUAGES:
        raise ValueError("Unexpected Vault locale set")
    english = catalogs["en"]
    for locale, catalog in catalogs.items():
        if catalog.keys() != english.keys():
            raise ValueError(f"Missing message section in {locale}")
        for group, reference in english.items():
            source = catalog[group]
            if source.keys() != reference.keys():
                raise ValueError(f"Mismatched keys in {locale}.{group}")
            for key, text in source.items():
                if not isinstance(text, str) or not text.strip():
                    raise ValueError(f"Empty translation: {locale}.{group}.{key}")
                identifiers = r"\b(?:N[01]|SHA3-384|JSON|Aevotum)\b"
                if sorted(re.findall(identifiers, text, re.ASCII)) != sorted(re.findall(identifiers, reference[key], re.ASCII)):
                    raise ValueError(f"Changed protocol identifier: {locale}.{group}.{key}")
                if locale != "en" and len(reference[key].split()) >= 5 and text == reference[key]:
                    raise ValueError(f"Untranslated sentence: {locale}.{group}.{key}")
    print(f"{len(catalogs)} offline Vault catalogs; {sum(map(len, english.values()))} messages per language.")


if __name__ == "__main__":
    check()
