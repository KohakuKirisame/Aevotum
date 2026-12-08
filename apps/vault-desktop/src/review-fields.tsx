import type { ReactNode } from "react";

export function Fields({ rows }: { rows: [string, ReactNode][] }) {
    return (
        <dl className="review-fields">
            {rows
                .filter(([, v]) => v !== null && v !== undefined)
                .map(([label, value]) => (
                    <div key={label}>
                        <dt>{label}</dt>
                        <dd><bdi dir={typeof value === "string" && /^(?:[0-9a-f]{16,}|[0-9]+(?::[0-9a-z]+)+|aevotum-n1-)/.test(value) ? "ltr" : "auto"}>{value}</bdi></dd>
                    </div>
                ))}
        </dl>
    );
}
