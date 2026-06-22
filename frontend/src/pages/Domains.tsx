import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api";
import { Loader2, Globe, Trash2, Plus } from "lucide-react";

export default function Domains() {
  const qc = useQueryClient();
  const [domain, setDomain] = useState("");
  const [email, setEmail] = useState("");
  const [reason, setReason] = useState("");
  const [challenge, setChallenge] = useState<any | null>(null);
  const [error, setError] = useState<string | null>(null);

  const domains = useQuery({
    queryKey: ["domains"],
    queryFn: () => api.get("/api/v1/domains").then((r) => r.data as any[]),
  });
  const authorizedEmails = useQuery({
    queryKey: ["authorized-emails"],
    queryFn: () => api.get("/api/v1/domains/authorized-emails").then((r) => r.data as any[]),
  });

  const register = useMutation({
    mutationFn: (d: string) => api.post("/api/v1/domains", { domain: d }),
    onSuccess: (r) => {
      setChallenge(r.data.challenge);
      setDomain("");
      setError(null);
      domains.refetch();
    },
    onError: (e: any) => setError(e?.response?.data?.detail || "Failed to register domain"),
  });

  const verify = useMutation({
    mutationFn: (id: number) => api.post(`/api/v1/domains/${id}/verify`),
    onSuccess: () => {
      setChallenge(null);
      domains.refetch();
    },
    onError: (e: any) => setError(e?.response?.data?.detail || "Verification failed"),
  });

  const remove = useMutation({
    mutationFn: (id: number) => api.delete(`/api/v1/domains/${id}`),
    onSuccess: () => domains.refetch(),
  });

  const addEmail = useMutation({
    mutationFn: () =>
      api.post("/api/v1/domains/authorized-emails", {
        email,
        investigation_reason: reason,
      }),
    onSuccess: () => {
      setEmail("");
      setReason("");
      authorizedEmails.refetch();
    },
    onError: (e: any) => setError(e?.response?.data?.detail || "Failed to add email"),
  });

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold flex items-center gap-2">
          <Globe className="w-6 h-6 text-sentinel-600" /> Domains
        </h1>
        <p className="text-slate-600">
          Register and verify organizational domains before running scans.
        </p>
      </header>

      {error && (
        <div className="card p-3 border-red-200 bg-red-50 text-red-800 text-sm">{error}</div>
      )}

      {/* Register domain */}
      <section className="card p-5 space-y-3">
        <h2 className="font-medium">Register a domain</h2>
        <div className="flex gap-2">
          <input
            className="input"
            placeholder="example.com"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
          />
          <button
            className="btn-primary"
            disabled={!domain || register.isPending}
            onClick={() => register.mutate(domain)}
          >
            {register.isPending ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
            Register
          </button>
        </div>

        {challenge && (
          <div className="bg-sentinel-50 border border-sentinel-100 rounded p-3 text-sm">
            <div className="font-medium mb-2">Publish this DNS TXT record:</div>
            <div className="font-mono">
              <div><span className="text-slate-500">Name:</span> {challenge.txt_record_name}</div>
              <div><span className="text-slate-500">Value:</span> {challenge.txt_record_value}</div>
            </div>
            <button
              className="btn-secondary mt-3"
              onClick={() => verify.mutate(challenge.id)}
              disabled={verify.isPending}
            >
              {verify.isPending ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
              Verify now
            </button>
          </div>
        )}
      </section>

      {/* Domains list */}
      <section className="card">
        <div className="px-5 py-3 border-b border-slate-200">
          <h2 className="font-medium">Verified domains</h2>
        </div>
        <table className="w-full text-sm">
          <thead className="bg-slate-50 text-slate-600">
            <tr>
              <th className="text-left px-5 py-2 font-medium">Domain</th>
              <th className="text-left px-5 py-2 font-medium">Status</th>
              <th className="text-left px-5 py-2 font-medium">Verified</th>
              <th className="text-left px-5 py-2 font-medium"></th>
            </tr>
          </thead>
          <tbody>
            {(domains.data || []).map((d) => (
              <tr key={d.id} className="border-t border-slate-100">
                <td className="px-5 py-2 font-mono">{d.domain}</td>
                <td className="px-5 py-2">
                  <span
                    className={`badge ${
                      d.status === "verified"
                        ? "bg-green-100 text-green-800"
                        : d.status === "pending"
                        ? "bg-amber-100 text-amber-800"
                        : "bg-red-100 text-red-800"
                    }`}
                  >
                    {d.status}
                  </span>
                </td>
                <td className="px-5 py-2">
                  {d.verified_at ? new Date(d.verified_at).toLocaleString() : "—"}
                </td>
                <td className="px-5 py-2 text-right">
                  {d.status === "pending" && (
                    <button
                      className="btn-secondary text-xs"
                      onClick={() => verify.mutate(d.id)}
                      disabled={verify.isPending}
                    >
                      Verify
                    </button>
                  )}
                  <button
                    className="ml-2 text-red-600 hover:text-red-800"
                    onClick={() => remove.mutate(d.id)}
                    title="Remove"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {/* Authorized emails */}
      <section className="card p-5 space-y-3">
        <h2 className="font-medium">Authorized investigation emails</h2>
        <p className="text-sm text-slate-600">
          Individual email addresses the org is authorized to search. A ticket
          number or investigation reason is mandatory for each entry.
        </p>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
          <input
            className="input"
            placeholder="user@example.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
          <input
            className="input md:col-span-2"
            placeholder="Ticket / investigation reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </div>
        <button
          className="btn-primary"
          disabled={!email || !reason || addEmail.isPending}
          onClick={() => addEmail.mutate()}
        >
          {addEmail.isPending ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
          Add email
        </button>

        <table className="w-full text-sm mt-4">
          <thead className="bg-slate-50 text-slate-600">
            <tr>
              <th className="text-left px-3 py-2 font-medium">Email</th>
              <th className="text-left px-3 py-2 font-medium">Reason</th>
            </tr>
          </thead>
          <tbody>
            {(authorizedEmails.data || []).map((e) => (
              <tr key={e.email} className="border-t border-slate-100">
                <td className="px-3 py-2 font-mono">{e.email}</td>
                <td className="px-3 py-2">{e.investigation_reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
