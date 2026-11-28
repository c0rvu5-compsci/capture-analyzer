import type {
  Capture,
  Comparison,
  FindingsResponse,
  Overview,
  PacketDetail,
  PacketPage,
} from "./types";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, init);
  if (!res.ok) {
    let message = res.statusText;
    try {
      message = (await res.json()).detail ?? message;
    } catch {
      /* response had no JSON body */
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

export const api = {
  list: (q = "") =>
    request<Capture[]>(
      `/api/captures${q ? `?q=${encodeURIComponent(q)}` : ""}`,
    ),

  upload: (file: File, force: boolean) => {
    const body = new FormData();
    body.append("file", file);
    return request<{ id: number; duplicate: boolean }>(
      `/api/captures?force=${force}`,
      {
        method: "POST",
        body,
      },
    );
  },

  overview: (id: number) => request<Overview>(`/api/captures/${id}`),
  remove: (id: number) =>
    request<{ deleted: number }>(`/api/captures/${id}`, { method: "DELETE" }),
  findings: (id: number) =>
    request<FindingsResponse>(`/api/captures/${id}/findings`),

  packets: (
    id: number,
    filters: URLSearchParams,
    offset: number,
    limit: number,
  ) => {
    const p = new URLSearchParams(filters);
    p.set("offset", String(offset));
    p.set("limit", String(limit));
    return request<PacketPage>(`/api/captures/${id}/packets?${p}`);
  },
  packet: (id: number, number: number) =>
    request<PacketDetail>(`/api/captures/${id}/packets/${number}`),

  compare: (a: number, b: number) =>
    request<Comparison>(`/api/compare?a=${a}&b=${b}`),
  download: async (id: number) => {
    const response = await fetch(`/api/captures/${id}/export?fmt=csv`, {
      method: "GET",
    });

    if (!response.ok) {
      throw new Error(`Download failed (${response.status})`);
    }

    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    
    const link = document.createElement("a");
    link.href = url;
    link.download = `capture_${id}_analysis.csv`;
    document.body.appendChild(link);
    link.click();
    
    link.remove();
    window.URL.revokeObjectURL(url);
  },
};
