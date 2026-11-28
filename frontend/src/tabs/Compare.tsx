// The project currently does not provide React's JSX type declarations.
// Keep this component buildable until @types/react is installed.
// @ts-nocheck
import { useState } from "react";
import { api } from "../api";
import type { Capture, Comparison } from "../types";
import {
  DataTable,
  H,
  Stat,
  btnPrimary,
  percentChange,
  formatNum,
  input,
} from "../ui";

export default function Compare({ captures }: { captures: Capture[] }) {
  // The list is newest-first, so the older analysis is second as the baseline.
  const [a, setA] = useState(captures[1]?.id);
  const [b, setB] = useState(captures[0]?.id);
  const [result, setResult] = useState<Comparison>();
  const [error, setError] = useState<string>();

  if (captures.length < 2) {
    return (
      <p className="text-sm text-neutral-500">
        You need at least two saved analyses to compare.
      </p>
    );
  }

  async function run() {
    setError(undefined);
    try {
      setResult(await api.compare(a, b));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const select = (value: number, set: (n: number) => void, label: string) => (
    <label className="text-xs text-neutral-500">
      {label}
      <br />
      <select
        className={`${input} text-neutral-900 dark:text-neutral-100`}
        value={value}
        onChange={(e) => set(Number(e.target.value))}
      >
        {captures.map((c) => (
          <option key={c.id} value={c.id}>
            #{c.id} {c.file_name}
          </option>
        ))}
      </select>
    </label>
  );

  return (
    <>
      <div className="flex flex-wrap items-end gap-3">
        {select(a, setA, "Baseline")}
        {select(b, setB, "Compare to")}
        <button className={btnPrimary} onClick={run}>
          Compare
        </button>
      </div>
      {error && <p className="mt-3 text-sm text-red-600">{error}</p>}
      {result && (
        <>
          <div className="mt-4 flex flex-wrap gap-3">
            <Stat
              value={`${formatNum(result.a.total_packets)} → ${formatNum(result.b.total_packets)}`}
              label={`packets ${percentChange(result.a.total_packets, result.b.total_packets)}`}
            />
            <Stat
              value={`${formatNum(result.a.total_bytes)} → ${formatNum(result.b.total_bytes)}`}
              label={`bytes ${percentChange(result.a.total_bytes, result.b.total_bytes)}`}
            />
          </div>
          <H>Protocols</H>
          <DataTable
            head={["Protocol", `#${result.a.id}`, `#${result.b.id}`, "Change"]}
            rows={result.protocols.map((p) => [
              p.protocol,
              formatNum(p.a),
              formatNum(p.b),
              percentChange(p.a, p.b) +
                (p.a === 0 ? " (new)" : p.b === 0 ? " (gone)" : ""),
            ])}
          />
          <H>Biggest host traffic changes (bytes)</H>
          <DataTable
            head={["Host", `#${result.a.id}`, `#${result.b.id}`, "Change"]}
            rows={result.host_changes.map((h) => [
              h.host,
              formatNum(h.a),
              formatNum(h.b),
              percentChange(h.a, h.b),
            ])}
          />
          <H>Hosts</H>
          <p className="text-sm">In both: {formatNum(result.hosts_in_both)}</p>
          <p className="text-sm">
            Only in #{result.a.id}: {formatNum(result.only_a_count)}{" "}
            <span className="text-neutral-500">{result.only_a.join(", ")}</span>
          </p>
          <p className="text-sm">
            Only in #{result.b.id}: {formatNum(result.only_b_count)}{" "}
            <span className="text-neutral-500">{result.only_b.join(", ")}</span>
          </p>
        </>
      )}
    </>
  );
}
