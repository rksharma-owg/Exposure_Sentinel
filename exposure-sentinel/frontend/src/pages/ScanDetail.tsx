import { useParams, Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api";

export default function ScanDetail() {
  const { id } = useParams<{ id: string }>();
  const scan = useQuery({
    queryKey: ["scan", id],
    queryFn: () => api.get(`/api/v1/scans/${id}`).then((r) => r.data),
    enabled: !!id,
  });
  const records = useQuery({
    queryKey: ["scan-records", id],
    queryFn: () => api.get(`/api/v1/scans/${id}/records`).then((r) => r.data as any[]),
    enabled: !!id,
  });
  const incidents = useQuery({
    queryKey: ["scan-incidents", id],
    queryFn: () => api.get(`/api/v1/scans/${id}/incidents`).then((r) => r.data as any[]),
    enabled: !!id,
  });

  return (
    <div className="space-y-6">
      <Link to="/scans" className="text-sm text-sentinel-600 hover:underline">
        ← Back to scans
      </Link>

      <header>
        <h1 className="text-2xl font-semibold">Scan {id?.slice(0, 8)}</h1>
        <p className="text-slate-600">
          Status: {scan.data?.status} · {scan.data?.records_found || 0} records ·{" "}
          {scan.data?.new_records || 0} new
        </p>
      </header>

      {incidents.data && incidents.data.length > 0 && (
        <section className="card border-red-200 bg-red-50">
          <div className="px-5 py-3 border-b border-red-200">
            <h2 className="font-medium text-red-900">Incidents</h2>
          </div>
          <div className="p-5 space-y-3">
            {incidents.data.map((i) => (
              <div key={i.id}>
                <div className="font-medium">{i.title}</div>
                <div className="text-sm text-slate-700">{i.summary}</div>
                <ul className="list-disc ml-5 mt-1 text-sm text-slate-700">
                  {i.recommendations.map((r: string, idx: number) => (
                    <li key={idx}>{r}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="card">
        <div className="px-5 py-3 border-b border-slate-200">
          <h2 className="font-medium">Exposure records (redacted)</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-slate-50 text-slate-600">
              <tr>
                <th className="text-left px-3 py-2 font-medium">Email</th>
                <th className="text-left px-3 py-2 font-medium">Source</th>
                <th className="text-left px-3 py-2 font-medium">PW</th>
                <th className="text-left px-3 py-2 font-medium">Hash</th>
                <th className="text-left px-3 py-2 font-medium">Severity</th>
                <th className="text-left px-3 py-2 font-medium">New?</th>
                <th className="text-left px-3 py-2 font-medium">Privileged</th>
                <th className="text-left px-3 py-2 font-medium">MFA</th>
              </tr>
            </thead>
            <tbody>
              {(records.data || []).map((r) => (
                <tr key={r.id} className="border-t border-slate-100">
                  <td className="px-3 py-2 font-mono text-xs">{r.email}</td>
                  <td className="px-3 py-2">{r.source_name}</td>
                  <td className="px-3 py-2">{r.has_password ? "✓" : ""}</td>
                  <td className="px-3 py-2 font-mono text-xs">{r.password_masked || "—"}</td>
                  <td className="px-3 py-2">
                    <span
                      className={`badge ${
                        r.severity === "critical"
                          ? "bg-red-100 text-red-800"
                          : r.severity === "high"
                          ? "bg-orange-100 text-orange-800"
                          : r.severity === "medium"
                          ? "bg-amber-100 text-amber-800"
                          : "bg-slate-100 text-slate-800"
                      }`}
                    >
                      {r.severity}
                    </span>
                  </td>
                  <td className="px-3 py-2">{r.is_new ? "🆕" : ""}</td>
                  <td className="px-3 py-2">{r.is_privileged ? "✓" : "—"}</td>
                  <td className="px-3 py-2">
                    {r.mfa_enabled === false ? "✗" : r.mfa_enabled ? "✓" : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
