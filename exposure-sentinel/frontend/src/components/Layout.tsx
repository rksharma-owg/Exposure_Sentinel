import { Link, useLocation, useNavigate } from "react-router-dom";
import { Shield, LayoutDashboard, Key, Globe, ScanLine, Bot, LogOut } from "lucide-react";

type Props = { children: React.ReactNode; user?: { email: string; roles: string[] } };

const navItems = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard },
  { to: "/agent", label: "Agent", icon: Bot },
  { to: "/api-keys", label: "API Keys", icon: Key },
  { to: "/domains", label: "Domains", icon: Globe },
  { to: "/scans", label: "Scans", icon: ScanLine },
];

export default function Layout({ children, user }: Props) {
  const location = useLocation();
  const navigate = useNavigate();
  const logout = () => {
    localStorage.removeItem("es_token");
    navigate("/login");
  };
  return (
    <div className="flex h-screen">
      <aside className="w-64 bg-sentinel-900 text-white flex flex-col">
        <div className="px-6 py-5 flex items-center gap-2 border-b border-white/10">
          <Shield className="w-6 h-6 text-sentinel-100" />
          <div>
            <div className="font-semibold leading-tight">Exposure Sentinel</div>
            <div className="text-[10px] text-sentinel-100/70 uppercase tracking-wider">
              Authorized Exposure Monitoring
            </div>
          </div>
        </div>
        <nav className="flex-1 px-2 py-4 space-y-1">
          {navItems.map((n) => {
            const Icon = n.icon;
            const active =
              location.pathname === n.to ||
              (n.to !== "/" && location.pathname.startsWith(n.to));
            return (
              <Link
                key={n.to}
                to={n.to}
                className={`flex items-center gap-3 px-3 py-2 rounded-md text-sm transition-colors ${
                  active
                    ? "bg-white/10 text-white"
                    : "text-sentinel-100/80 hover:bg-white/5 hover:text-white"
                }`}
              >
                <Icon className="w-4 h-4" />
                {n.label}
              </Link>
            );
          })}
        </nav>
        <div className="px-4 py-4 border-t border-white/10 text-xs text-sentinel-100/70">
          {user?.email || "—"}
          <div className="mt-1">
            Roles: {(user?.roles || []).join(", ") || "—"}
          </div>
          <button
            onClick={logout}
            className="mt-3 flex items-center gap-1 text-sentinel-100/80 hover:text-white"
          >
            <LogOut className="w-3 h-3" /> Sign out
          </button>
        </div>
      </aside>
      <main className="flex-1 overflow-auto p-8">{children}</main>
    </div>
  );
}
