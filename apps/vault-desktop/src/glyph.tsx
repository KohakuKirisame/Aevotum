const paths = {
    wallet: "M20 8H5a2 2 0 0 1 0-4h13v4 M4 8v10a2 2 0 0 0 2 2h14V8 M20 12h-5v4h5",
    verification: "m12 3 8 3v6c0 4-4 7-8 9-4-2-8-5-8-9V6z m-4 9 3 3 5-6",
    custody: "m9 13-6 6v2h4v-3h3l3-3 M21 8a6 6 0 1 1-12 0 6 6 0 0 1 12 0 M17 6h.01",
    network: "M6 17 10 8 m4 0 4 9 M8 18h8 M12 3a2.5 2.5 0 1 0 .01 0 M5 16a2.5 2.5 0 1 0 .01 0 M19 16a2.5 2.5 0 1 0 .01 0",
    transfer: "M3 8h16l-4-4 M21 16H5l4 4",
    account: "M3 7l9-4 9 4-9 4z M5 10v7l7 4 7-4v-7 M12 12v8",
} as const;

export function Glyph({ name }: { name: keyof typeof paths }) {
    return <svg className="glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor"
        strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d={paths[name]} />
    </svg>;
}
