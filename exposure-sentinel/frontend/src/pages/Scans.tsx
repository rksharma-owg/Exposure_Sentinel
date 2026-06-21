import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api";
import { Loader2, ScanLine } from "lucide-react";

export default function Scans() {
  const qc = useQueryClient();
  const [reason, setReason] = useState("");

  const scans = useQuery({
    queryKey: ["scans"],
    queryFn: () => api.get("/api/v1/scans").then((r) => r.data as any[]),
  });

  const run = useMutation({
    mutationFn: () =>
      api.post("/api/v1/scans", { investigation_reason: reason }),
    onSuccess: () => {
      setReason("");
      scans.refetch();
    },
  });

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold flex items-center gap-2">
          <ScanLine className="w-6 h-6 text-sentinel-600" /> Scans
        </h1>
      </header>

      <section className="card p-5 space-y-3">
        <h2 className="font-medium">Run a new scan</h2>
        <input
          className="input"
          placeholder="Investigation reason / ticket # (mandatory)"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
        <button
          className="btn-primary"
          disabled={!reason || run.isPending}
          onClick={() => run.mutate()}
        >
          {run.isPending ? <Loader2 className="w-4 h-4 animate-spin" /> : <ScanLine className="w-4 h-4" />}
          Start scan
        </button>
        {run.isError && (
          <div className="text-sm text-red-700 bg-red-50 p-2 rounded">
            {(run.error as any)?.response?.data?.detail || "Scan failed"}
          </div>
        )}
      </section>

      <section className="card">
        <table className="w-full text-sm">
          <thead className="bg-slate-50 text-slate-600">
            <tr>
              <th className="text-left px-5 py-2 font-medium">ID</th>
              <th className="text-left px-5 py-2 font-medium">Status</th>
              <th className="text-left px-5 py-2 font-medium">Records</th>
              <th className="text-left px-5 py-2 font-medium">New</th>
              <th className="text-left px-5 py-2 font-medium">Started</th>
            </tr>
          </thead>
          <tbody>
            {(scans.data || []).map((s) => (
              <tr key={s.id} className="border-t border-slate-100">
                <td className="px-5 py-2 font-mono text-xs">
                  <Link to={`/scans/${s.id}`} className="text-sentinel-600 hover:underline">
                    {s.id.slice(0, 8)}
                  </Link>
                </td>
                <td className="px-5 py-2">{s.status}</td>
                <td className="px-5 py-2">{s.records_found}</td>
                <td className="px-5 py-2">{s.new_records}</td>
                <td className="px-5 py-2">{new Date(s.started_at).toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
