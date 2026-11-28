import { useState, type FormEvent } from "react";
import { api } from "../api";
import {
  Async,
  DataTable,
  H,
  btn,
  btnPrimary,
  formatNum,
  input,
  useAsync,
} from "../ui";

const LIMIT = 50;

function PacketDetailPanel({ id, number }: { id: number; number: number }) {
  const state = useAsync(() => api.packet(id, number), [id, number]);
  return (
    <div className="mt-4">
      <Async state={state}>
        {(d) => (
          <>
            <H>
              Packet {number} · {d.layers.map((l) => l.layer).join(" › ")}
            </H>
            {d.layers.map((l) => (
              <details key={l.layer} className="my-1">
                <summary className="cursor-pointer py-1 text-sm">
                  <b>{l.layer}</b>{" "}
                  <span className="text-neutral-500">
                    ({Object.keys(l.fields).length} fields)
                  </span>
                </summary>
                <DataTable
                  head={["Field", "Value"]}
                  rows={Object.entries(l.fields)}
                />
              </details>
            ))}
          </>
        )}
      </Async>
    </div>
  );
}

export default function Packets({ id }: { id: number }) {
  const [filters, setFilters] = useState("");
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<number | null>(null);
  const state = useAsync(
    () => api.packets(id, new URLSearchParams(filters), offset, LIMIT),
    [id, filters, offset],
  );

  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const p = new URLSearchParams();
    new FormData(e.currentTarget).forEach((v, k) => {
      if (typeof v === "string" && v) p.set(k, v);
    });
    setOffset(0);
    setOpen(null);
    setFilters(p.toString());
  }

  return (
    <div className="flex items-start">
      <div className="min-w-0 flex-1">
        <form onSubmit={submit} className="mb-3 flex flex-wrap gap-2">
          {/* ...your filter inputs, unchanged... */}
        </form>

        <Async state={state}>
          {(d) => {
            const to = offset + d.packets.length;
            return (
              <>
                <p className="mb-2 text-xs text-neutral-500">
                  {d.total ? offset + 1 : 0}–{to} of {formatNum(d.total)}{" "}
                  packets · click a row for full detail
                </p>
                <DataTable
                  head={[
                    "#",
                    "Time",
                    "Protocol",
                    "Source",
                    "Destination",
                    "Ports",
                    "Length",
                  ]}
                  rows={d.packets.map((p) => [
                    p.number,
                    p.timestamp,
                    p.protocol,
                    p.source,
                    p.destination,
                    p.src_port != null ? `${p.src_port} → ${p.dst_port}` : "",
                    p.length,
                  ])}
                  onRow={(i) => {
                    const number = d.packets[i].number;
                    setOpen((current) => (current === number ? null : number));
                  }}
                />

                <div className="mt-3 flex gap-2">
                  <button
                    className={btn}
                    disabled={offset === 0}
                    onClick={() => setOffset(Math.max(0, offset - LIMIT))}
                  >
                    Prev
                  </button>
                  <button
                    className={btn}
                    disabled={to >= d.total}
                    onClick={() => setOffset(offset + LIMIT)}
                  >
                    Next
                  </button>
                </div>
              </>
            );
          }}
        </Async>
      </div>

      <aside
        className={`sticky top-4 shrink-0 overflow-auto rounded-lg bg-slate-900 text-white transition-all duration-300 ${
          open !== null ? "ml-4 max-h-[calc(100vh-2rem)] w-96 p-3" : "w-0"
        }`}
      >
        {open !== null && <PacketDetailPanel id={id} number={open} />}
      </aside>
    </div>
  );
}
