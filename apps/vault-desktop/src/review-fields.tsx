import type { ReactNode } from "react";

export function Fields({ rows }: { rows: [string, ReactNode][] }) {
    return (
        <dl className="review-fields">
            {rows
                .filter(([, v]) => v !== null && v !== undefined)
                .map(([label, value]) => (
                    <div key={label}>
                        <dt>{label}</dt>
                        <dd>{value}</dd>
                    </div>
                ))}
        </dl>
    );
}
