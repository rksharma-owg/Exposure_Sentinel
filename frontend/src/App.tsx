import { Routes, Route, Navigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import Login from "./pages/Login";
import SetupWizard from "./pages/SetupWizard";
import Dashboard from "./pages/Dashboard";
import ApiKeyManagement from "./pages/ApiKeyManagement";
import Domains from "./pages/Domains";
import Scans from "./pages/Scans";
import ScanDetail from "./pages/ScanDetail";
import AgentChat from "./pages/AgentChat";
import Layout from "./components/Layout";
import { api } from "./api";

export default function App() {
  const me = useQuery({
    queryKey: ["me"],
    queryFn: () => api.get("/api/v1/auth/me").then((r) => r.data),
    retry: false,
  });

  if (me.isError) {
    return (
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }

  if (me.isLoading) {
    return <div className="p-8 text-slate-500">Loading…</div>;
  }

  return (
    <Layout user={me.data}>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/setup" element={<SetupWizard />} />
        <Route path="/api-keys" element={<ApiKeyManagement />} />
        <Route path="/domains" element={<Domains />} />
        <Route path="/scans" element={<Scans />} />
        <Route path="/scans/:id" element={<ScanDetail />} />
        <Route path="/agent" element={<AgentChat />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  );
}
