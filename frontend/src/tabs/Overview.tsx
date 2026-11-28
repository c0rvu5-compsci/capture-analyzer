import { api } from "../api";
import { Async, DataTable, H, Stat, btn, formatNum, useAsync } from "../ui";

export default function Overview({
  id,
  onDeleted,
}: {
  id: number;
  onDeleted: () => void;
}) {
  const state = useAsync(() => api.overview(id), [id]);

  async function remove() {
    if (!confirm("Delete this analysis?")) return;
    await api.remove(id);
    onDeleted();
  }

  async function download() {
    if (!confirm("Download this Analysis?")) return;
    await api.download(id);
  }

  return (
    <Async state={state}>
      {(ovrvw) => {
        const max = Math.max(...ovrvw.protocols.map((p) => p.packets), 1);
        return (
          <>
            <div className="flex flex-wrap gap-3">
              <Stat
                value={formatNum(ovrvw.capture.total_packets)}
                label="packets"
              />
              <Stat
                value={formatNum(ovrvw.capture.total_bytes)}
                label="bytes"
              />
              <Stat
                value={ovrvw.capture.analyzed_at.replace("T", " ")}
                label={`analyzed · ${ovrvw.capture.file_name}`}
              />
              <Stat
                value={formatNum(
                  ovrvw.capture.total_bytes / ovrvw.capture.total_packets,
                )}
                label={`Bytes Per Package · ${ovrvw.capture.file_name}`}
              />
            </div>
            {ovrvw.tags.length > 0 && (
              <p className="mt-3 flex flex-wrap gap-1">
                {ovrvw.tags.map((t) => (
                  <span
                    key={t}
                    className="rounded-full border border-neutral-300 px-2 text-xs dark:border-neutral-700"
                  >
                    {t}
                  </span>
                ))}
              </p>
            )}
            {ovrvw.capture.note && (
              <p className="mt-2 text-sm text-neutral-500">
                Note: {ovrvw.capture.note}
              </p>
            )}

            <H>Protocols</H>
            {ovrvw.protocols.map((p) => (
              <div
                key={p.protocol}
                className="my-1 flex items-center gap-2 text-sm"
              >
                <span className="w-28 truncate">{p.protocol}</span>
                <div
                  className="h-2.5 rounded bg-blue-600"
                  style={{ width: `${(p.packets / max) * 60}%`, minWidth: 2 }}
                />
                <span className="text-xs text-neutral-500">
                  {formatNum(p.packets)}
                </span>
              </div>
            ))}

            <H>Top talkers</H>
            <DataTable
              head={["Host", "Packets", "Bytes"]}
              rows={ovrvw.top_hosts.map((h) => [
                h.host,
                formatNum(h.packets),
                formatNum(h.bytes),
              ])}
            />
            <H>Top conversations</H>
            <DataTable
              head={["Hosts", "Packets", "Bytes"]}
              rows={ovrvw.top_conversations.map((c) => [
                `${c.a} ↔ ${c.b}`,
                formatNum(c.packets),
                formatNum(c.bytes),
              ])}
            />
            <button className={`${btn} mt-6 text-red-600 p-2`} onClick={remove}>
              Delete this analysis
            </button>
            <>  </>
            <a className={`${btn} mt-6 text-green-600 p-2`} href={`/api/captures/${id}/export?fmt=csv`}>
              Export CSV
            </a>
            <>  </>
            <a className={`${btn} mt-6 text-blue-600 p-2`} href={`/api/captures/${id}/export?fmt=json`}>
              Export JSON
            </a>
          </>
        );
      }}
    </Async>
  );
}
