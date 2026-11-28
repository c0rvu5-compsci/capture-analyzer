import { api } from "../api";
import { Async, useAsync } from "../ui";

const BADGE = {
  high: "bg-red-600",
  medium: "bg-amber-600",
  low: "bg-neutral-500",
} as const;

export default function Findings({ id }: { id: number }) {
  const state = useAsync(() => api.findings(id), [id]);
  return (
    <Async state={state}>
      {(d) => (
        <div className="space-y-2 text-sm">
          {d.findings.length === 0 && <p>No anomalies flagged.</p>}
          {d.findings.map((f, i) => (
            <p key={i}>
              <span
                className={`mr-2 rounded px-1.5 py-0.5 text-xs uppercase text-white ${BADGE[f.severity]}`}
              >
                {f.severity}
              </span>
              <b>{f.kind}</b>: {f.description}
            </p>
          ))}
          {d.notes.map((n, i) => (
            <p key={i} className="text-neutral-500">
              Note: {n}
            </p>
          ))}
          <p className="text-xs text-neutral-500">Heuristic Checks Only</p>
        </div>
      )}
    </Async>
  );
}
