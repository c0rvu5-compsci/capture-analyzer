import { useEffect, useState, type ReactNode } from "react";

export const formatNum = (n: number) => n.toLocaleString();

export function percentChange(a: number, b: number): string {
  const d = b - a;
  const sign = d > 0 ? "+" : "";
  return `${sign}${formatNum(d)}${a ? ` (${sign}${Math.round((d / a) * 100)}%)` : ""}`;
}

export function percentOf(a: number, b: number): string {
  return formatNum(a / b);
}

export const btn =
  "rounded-md border border-neutral-300 px-3 py-1.5 text-sm hover:bg-neutral-100 disabled:opacity-40 dark:border-neutral-700 dark:hover:bg-neutral-800";
export const btnPrimary =
  "rounded-md bg-blue-600 px-3 py-1.5 text-sm text-white hover:bg-blue-500 disabled:opacity-40";
export const input =
  "rounded-md border border-neutral-300 bg-white px-2 py-1.5 text-sm dark:border-neutral-700 dark:bg-neutral-900";

export const H = ({ children }: { children: ReactNode }) => (
  <h3 className="mb-2 mt-6 text-sm font-semibold">{children}</h3>
);

export const Stat = ({ value, label }: { value: ReactNode; label: string }) => (
  <div className="rounded-lg border border-neutral-200 bg-white px-4 py-2.5 dark:border-neutral-800 dark:bg-neutral-900">
    <div className="text-lg font-semibold">{value}</div>
    <div className="text-xs text-neutral-500">{label}</div>
  </div>
);

type Cell = string | number;

export function DataTable({
  head,
  rows,
  onRow,
}: {
  head: string[];
  rows: Cell[][];
  onRow?: (index: number) => void;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-neutral-500">
          <tr>
            {head.map((h) => (
              <th key={h} className="px-2 py-1 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr
              key={i}
              onClick={onRow && (() => onRow(i))}
              className={`border-t border-neutral-200 dark:border-neutral-800 ${
                onRow
                  ? "cursor-pointer hover:bg-neutral-100 dark:hover:bg-neutral-800"
                  : ""
              }`}
            >
              {row.map((c, j) => (
                <td key={j} className="whitespace-nowrap px-2 py-1">
                  {c}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export interface AsyncState<T> {
  data?: T;
  error?: string;
  loading: boolean;
}

/** Runs an async function whenever deps change; keeps the previous data while reloading. */
export function useAsync<T>(
  fn: () => Promise<T>,
  deps: unknown[],
): AsyncState<T> {
  const [state, setState] = useState<AsyncState<T>>({ loading: true });
  useEffect(() => {
    let live = true;
    setState((s) => ({ ...s, loading: true, error: undefined }));
    fn()
      .then((data) => live && setState({ data, loading: false }))
      .catch(
        (e: Error) => live && setState({ error: e.message, loading: false }),
      );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return state;
}

export function Async<T>({
  state,
  children,
}: {
  state: AsyncState<T>;
  children: (data: T) => ReactNode;
}) {
  if (state.error) return <p className="text-sm text-red-600">{state.error}</p>;
  if (!state.data) return <p className="text-sm text-neutral-500">Loading...</p>;
  return <>{children(state.data)}</>;
}
