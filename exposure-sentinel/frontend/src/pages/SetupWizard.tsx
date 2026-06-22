import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Eye, EyeOff, ShieldCheck, AlertCircle, Loader2, ExternalLink } from "lucide-react";
import { api } from "../api";

export default function SetupWizard() {
  const navigate = useNavigate();
  const [key, setKey] = useState("");
  const [show, setShow] = useState(false);
  const [testResult, setTestResult] = useState<string | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const status = useQuery({
    queryKey: ["api-key-status"],
    queryFn: () => api.get("/api/v1/dehashed/api-key").then((r) => r.data),
  });

  const saveMutation = useMutation({
    mutationFn: (k: string) =>
      api.post("/api/v1/dehashed/api-key", { key: k }),
    onSuccess: () => {
      setTestResult("API key stored securely. DeHashed monitoring is now enabled.");
      setTestError(null);
      setKey("");
      status.refetch();
    },
    onError: (err: any) => {
      const cat = err?.response?.data?.detail?.error_category || "unknown";
      const msg = err?.response?.data?.detail?.message || "Validation failed.";
      setTestError(`${cat}: ${msg}`);
      setTestResult(null);
    },
  });

  const testMutation = useMutation({
    mutationFn: () => api.post("/api/v1/dehashed/api-key/test"),
    onSuccess: (r) => {
      if (r.data.success) {
        setTestResult(`Connection successful. Key: ${r.data.masked}`);
        setTestError(null);
      } else {
        setTestError(`Connection failed: ${r.data.error_category}`);
        setTestResult(null);
      }
      status.refetch();
    },
    onError: () => {
      setTestError("Connection test failed.");
    },
  });

  const removeMutation = useMutation({
    mutationFn: () => api.delete("/api/v1/dehashed/api-key"),
    onSuccess: () => {
      setTestResult("API key removed. All DeHashed searches are now disabled.");
      setTestError(null);
      status.refetch();
    },
  });

  const configured = status.data?.configured;

  return (
    <div className="max-w-2xl mx-auto space-y-6">
      <header>
        <h1 className="text-2xl font-semibold flex items-center gap-2">
          <ShieldCheck className="w-6 h-6 text-sentinel-600" />
          DeHashed API Key Setup
        </h1>
        <p className="text-slate-600 mt-1">
          Your API key is stored only in an approved secrets manager and never
          returned to this page in plaintext.
        </p>
      </header>

      {/* Status card */}
      <section className="card p-5">
        <h2 className="font-medium text-slate-800 mb-3">Current configuration</h2>
        {status.isLoading ? (
          <div className="text-slate-500">Loading…</div>
        ) : configured ? (
          <dl className="grid grid-cols-3 gap-2 text-sm">
            <dt className="text-slate-500">Configured key</dt>
            <dd className="col-span-2 font-mono">{status.data.masked}</dd>
            <dt className="text-slate-500">Status</dt>
            <dd className="col-span-2">
              {status.data.active ? (
                <span className="badge bg-green-100 text-green-800">Active</span>
              ) : (
                <span className="badge bg-red-100 text-red-800">Inactive</span>
              )}
            </dd>
            <dt className="text-slate-500">Last validated</dt>
            <dd className="col-span-2">
              {status.data.last_validated_at
                ? new Date(status.data.last_validated_at).toLocaleString()
                : "—"}
            </dd>
            <dt className="text-slate-500">Last status</dt>
            <dd className="col-span-2">{status.data.last_validation_status || "—"}</dd>
          </dl>
        ) : (
          <div className="text-amber-700 bg-amber-50 border border-amber-200 rounded-md p-3 text-sm flex items-start gap-2">
            <AlertCircle className="w-4 h-4 mt-0.5" />
            <span>No DeHashed API key is configured.</span>
          </div>
        )}
      </section>

      {/* Input card */}
      <section className="card p-5">
        <h2 className="font-medium text-slate-800 mb-3">
          {configured ? "Replace API key" : "Add API key"}
        </h2>
        <p className="text-sm text-slate-600 mb-4">
          The key is sent over HTTPS to the backend only. It is never displayed,
          logged, or shared with the agent.
        </p>
        <label className="label">DeHashed API Key</label>
        <div className="flex gap-2">
          <input
            type={show ? "text" : "password"}
            className="input font-mono"
            placeholder="dh_••••••••••••••••"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            autoComplete="off"
          />
          <button
            type="button"
            className="btn-secondary"
            onClick={() => setShow((s) => !s)}
            title={show ? "Hide key" : "Show key"}
          >
            {show ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
          </button>
        </div>

        <div className="mt-5 flex flex-wrap gap-2">
          <button
            className="btn-primary"
            disabled={!key || key.length < 12 || saveMutation.isPending}
            onClick={() => saveMutation.mutate(key)}
          >
            {saveMutation.isPending ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <ShieldCheck className="w-4 h-4" />
            )}
            Save Securely
          </button>

          {configured && (
            <button
              className="btn-secondary"
              disabled={testMutation.isPending}
              onClick={() => testMutation.mutate()}
            >
              {testMutation.isPending ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : null}
              Test Connection
            </button>
          )}

          {configured && (
            <button
              className="btn-danger"
              disabled={removeMutation.isPending}
              onClick={() => {
                if (confirm("Remove the API key? This disables all scans immediately.")) {
                  removeMutation.mutate();
                }
              }}
            >
              Remove API Key
            </button>
          )}

          <button className="btn-secondary" onClick={() => navigate("/")}>
            Cancel
          </button>
        </div>

        <a
          href="https://dehashed.com/doc"
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1 text-sm text-sentinel-600 hover:underline mt-4"
        >
          Where do I get a DeHashed API key? <ExternalLink className="w-3 h-3" />
        </a>
      </section>

      {/* Result */}
      {testResult && (
        <div className="card p-4 border-green-200 bg-green-50 text-green-800 text-sm">
          {testResult}
        </div>
      )}
      {testError && (
        <div className="card p-4 border-red-200 bg-red-50 text-red-800 text-sm">
          {testError}
        </div>
      )}
    </div>
  );
}
