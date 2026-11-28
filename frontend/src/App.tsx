import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api";
import type { Capture } from "./types";
import { btnPrimary, formatNum, input } from "./ui";
import Compare from "./tabs/Compare";
import Findings from "./tabs/Findings";
import Overview from "./tabs/Overview";
import Packets from "./tabs/Packets";

const TABS = ["overview", "findings", "packets", "compare"] as const;
type Tab = (typeof TABS)[number];

export default function App() {
  const [captures, setCaptures] = useState<Capture[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState<{ text: string; error?: boolean }>({
    text: "",
  });
  const fileRef = useRef<HTMLInputElement>(null);

  const refresh = useCallback(
    () =>
      api
        .list(query)
        .then(setCaptures)
        .catch((e: Error) => setStatus({ text: e.message, error: true })),
    [query],
  );
  useEffect(() => {
    refresh();
  }, [refresh]);

  async function upload(file: File, force = false): Promise<void> {
    setStatus({
      text: `Analyzing ${file.name}... large captures can take a while.`,
    });
    try {
      const r = await api.upload(file, force);
      if (
        r.duplicate &&
        confirm("This capture was already analyzed. Re-analyze it?")
      ) {
        return upload(file, true);
      }
      setStatus({
        text: r.duplicate ? "Opened existing analysis." : "Analysis complete.",
      });
      await refresh();
      setSelected(r.id);
      if (tab === "compare") setTab("overview");
    } catch (e) {
      setStatus({ text: (e as Error).message, error: true });
    }
  }

  function renderTab() {
    if (tab === "compare") return <Compare captures={captures} />;
    if (selected === null)
      return (
        <p className="text-sm text-neutral-500">
          Upload a capture or pick a past analysis.
        </p>
      );
    // key={selected} resets each tab's state when a different analysis is chosen
    switch (tab) {
      case "overview":
        return (
          <Overview
            key={selected}
            id={selected}
            onDeleted={() => {
              setSelected(null);
              refresh();
            }}
          />
        );
      case "findings":
        return <Findings key={selected} id={selected} />;
      case "packets":
        return <Packets key={selected} id={selected} />;
    }
  }

  return (
    <>
      <div className="flex min-h-screen flex-col bg-stone-50 text-sm text-neutral-900 md:flex-row dark:bg-neutral-950 dark:text-neutral-100">
        <aside className="w-full shrink-0 border-b border-neutral-200 bg-white p-4 md:w-72 md:border-b-0 md:border-r dark:border-neutral-800 dark:bg-neutral-900">
          <h1 className="mb-3 text-base font-semibold">Capture Analyzer</h1>
          <input
            ref={fileRef}
            type="file"
            accept=".pcap,.pcapng,.cap"
            hidden
            onChange={(e) => {
              const file = e.target.files?.[0];
              e.target.value = "";
              if (file) upload(file);
            }}
          />
          <button
            className={btnPrimary}
            onClick={() => fileRef.current?.click()}
          >
            Add A Capture...
          </button>
          <p
            className={`my-2 text-xs ${status.error ? "text-red-600" : "text-neutral-500"}`}
          >
            {status.text}
          </p>
          <input
            className={`${input} mb-3 w-full`}
            placeholder="Search file, tag, or note"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <div className="space-y-1">
            {captures.length === 0 && (
              <p className="text-xs text-neutral-500">No analyses found.</p>
            )}
            {captures.map((capture) => (
              <button
                key={capture.id}
                onClick={() => {
                  setSelected(capture.id);
                  if (tab === "compare") setTab("overview");
                }}
                className={`block w-full rounded-md border p-2 text-left hover:bg-neutral-100 dark:hover:bg-neutral-800 ${
                  capture.id === selected ? "border-blue-600" : "border-transparent"
                }`}
              >
                <div className="truncate font-medium">
                  #{capture.id} {capture.file_name}
                </div>
                <div className="text-xs text-neutral-500">
                  {capture.analyzed_at.replace("T", " ")} ·{" "}
                  {formatNum(capture.total_packets)} pkts
                </div>
                {capture.tags && capture.tags.length > 0 && (
                  <div className="mt-1 flex flex-wrap gap-1">
                    {capture.tags.map((tag) => (
                      <span
                        key={tag}
                        className="rounded-full border border-neutral-300 px-1.5 text-xs dark:border-neutral-700"
                      >
                        {tag}
                      </span>
                    ))}
                  </div>
                )}
              </button>
            ))}
          </div>
        </aside>

        <main className="min-w-0 flex-1 p-5">
          <nav className="mb-4 flex gap-1 border-b border-neutral-200 dark:border-neutral-800">
            {TABS.map((t) => (
              <button
                key={t}
                onClick={() => setTab(t)}
                className={`-mb-px border-b-2 px-3 py-2 capitalize ${
                  t === tab
                    ? "border-blue-600 text-blue-600"
                    : "border-transparent hover:text-blue-600"
                }`}
              >
                {t}
              </button>
            ))}
          </nav>
          {renderTab()}
        </main>
      </div>
    </>
  );
}
