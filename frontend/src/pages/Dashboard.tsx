import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api";
import { AlertTriangle, CheckCircle2, ScanLine, Globe, Key } from "lucide-react";

export default function Dashboard() {
  const status = useQuery({
    queryKey: ["api-key-status"],
    queryFn: () => api.get("/api/v1/dehashed/api-key").then((r) => r.data),
  });
  const domains = useQuery({
    queryKey: ["domains"],
    queryFn: () => api.get("/api/v1/domains").then((r) => r.data as any[]),
  });
  const scans = useQuery({
    queryKey: ["scans"],
    queryFn: () => api.get("/api/v1/scans").then((r) => r.data as any[]),
  });

  const keyConfigured = status.data?.configured && status.data?.active;
  const verifiedDomains = (domains.data || []).filter((d) => d.status === "verified").length;

  return (
    <div className="space-y-6">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold">Dashboard</h1>
          <p className="text-slate-600">Exposure monitoring overview</p>
        </div>
        <Link to="/agent" className="btn-primary">
          Open Agent
        </Link>
      </header>

      {/* Setup checklist */}
      {!keyConfigured && (
        <div className="card border-amber-200 bg-amber-50 p-4 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-600 flex-shrink-0 mt-0.5" />
          <div className="flex-1">
            <div className="font-medium text-amber-900">Setup incomplete</div>
            <p className="text-sm text-amber-800 mt-1">
              No active DeHashed API key configured. All scans are disabled until
              an admin completes the secure onboarding flow.
            </p>
            <Link to="/setup" className="btn-primary mt-3 inline-flex">
              <Key className="w-4 h-4" /> Configure API key
            </Link>
          </div>
        </div>
      )}

      {/* Stat cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <StatCard
          title="API Key"
          icon={Key}
          value={keyConfigured ? status.data.masked : "Not configured"}
          status={keyConfigured ? "ok" : "warn"}
        />
        <StatCard
          title="Verified Domains"
          icon={Globe}
          value={String(verifiedDomains)}
          status={verifiedDomains > 0 ? "ok" : "warn"}
        />
        <StatCard
          title="Total Scans"
          icon={ScanLine}
          value={String(scans.data?.length || 0)}
        />
        <StatCard
          title="Last Validation"
          icon={CheckCircle2}
          value={
            status.data?.last_validated_at
              ? new Date(status.data.last_validated_at).toLocaleString()
              : "—"
          }
          status={
            status.data?.last_validation_status === "success" ? "ok" : "warn"
          }
        />
      </div>

      {/* Recent scans */}
      <section className="card">
        <div className="px-5 py-3 border-b border-slate-200 flex items-center justify-between">
          <h2 className="font-medium">Recent scans</h2>
          <Link to="/scans" className="text-sm text-sentinel-600 hover:underline">
            View all →
          </Link>
        </div>
        <table className="w-full text-sm">
          <thead className="bg-slate-50 text-slate-600">
            <tr>
              <th className="text-left px-5 py-2 font-medium">Scan ID</th>
              <th className="text-left px-5 py-2 font-medium">Status</th>
              <th className="text-left px-5 py-2 font-medium">Records</th>
              <th className="text-left px-5 py-2 font-medium">New</th>
              <th className="text-left px-5 py-2 font-medium">Started</th>
            </tr>
          </thead>
          <tbody>
            {(scans.data || []).slice(0, 8).map((s) => (
              <tr key={s.id} className="border-t border-slate-100">
                <td className="px-5 py-2 font-mono text-xs">
                  <Link to={`/scans/${s.id}`} className="text-sentinel-600 hover:underline">
                    {s.id.slice(0, 8)}
                  </Link>
                </td>
                <td className="px-5 py-2">{s.status}</td>
                <td className="px-5 py-2">{s.records_found}</td>
                <td className="px-5 py-2">{s.new_records}</td>
                <td className="px-5 py-2">
                  {new Date(s.started_at).toLocaleString()}
                </td>
              </tr>
            ))}
            {(!scans.data || scans.data.length === 0) && (
              <tr>
                <td colSpan={5} className="px-5 py-8 text-center text-slate-500">
                  No scans yet. Run one from the <Link to="/agent" className="text-sentinel-600">Agent</Link>.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
    </div>
  );
}

function StatCard({
  title,
  value,
  icon: Icon,
  status,
}: {
  title: string;
  value: string;
  icon: any;
  status?: "ok" | "warn";
}) {
  return (
    <div className="card p-5">
      <div className="flex items-center justify-between mb-2">
        <span className="text-xs uppercase tracking-wider text-slate-500">{title}</span>
        <Icon className="w-4 h-4 text-slate-400" />
      </div>
      <div
        className={`font-mono text-sm ${
          status === "warn" ? "text-amber-700" : "text-slate-900"
        }`}
      >
        {value}
      </div>
    </div>
  );
}
