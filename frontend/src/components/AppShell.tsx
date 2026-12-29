import { useState, type ReactNode } from "react";
import {
  Award,
  DatabaseBackup,
  FileSignature,
  KeyRound,
  LayoutDashboard,
  ListX,
  Lock,
  Menu,
  Moon,
  ScrollText,
  Settings,
  ShieldCheck,
  Sun,
  LayoutTemplate,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { isDark, toggleTheme } from "@/lib/theme";

export type PageKey =
  | "overview"
  | "keys"
  | "certificates"
  | "csrs"
  | "crls"
  | "templates"
  | "audit"
  | "backups"
  | "settings";

const NAV_ITEMS: {
  key: PageKey;
  label: string;
  icon: typeof LayoutDashboard;
}[] = [
  { key: "overview", label: "Overview", icon: LayoutDashboard },
  { key: "keys", label: "Keys", icon: KeyRound },
  { key: "certificates", label: "Certificates", icon: Award },
  { key: "csrs", label: "CSRs", icon: FileSignature },
  { key: "crls", label: "CRLs", icon: ListX },
  { key: "templates", label: "Templates", icon: LayoutTemplate },
  { key: "audit", label: "Audit Log", icon: ScrollText },
  { key: "backups", label: "Backups", icon: DatabaseBackup },
  { key: "settings", label: "Settings", icon: Settings },
];

type Props = {
  active: PageKey;
  onNavigate: (page: PageKey) => void;
  onLock: () => void;
  children: ReactNode;
};

export function AppShell({ active, onNavigate, onLock, children }: Props) {
  const [dark, setDark] = useState(() => isDark());
  const [navOpen, setNavOpen] = useState(false);
  const activeLabel =
    NAV_ITEMS.find((item) => item.key === active)?.label ?? "pkit";

  const navigate = (page: PageKey) => {
    onNavigate(page);
    setNavOpen(false);
  };

  return (
    <div className="flex h-dvh overflow-hidden bg-background text-foreground">
      {navOpen && (
        <button
          type="button"
          aria-label="Close navigation"
          className="fixed inset-0 z-30 bg-black/40 md:hidden"
          onClick={() => setNavOpen(false)}
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 shrink-0 flex-col border-r border-border bg-sidebar text-sidebar-foreground transition-transform duration-200 md:static md:w-56 md:translate-x-0 ${
          navOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex items-center justify-between gap-2.5 border-b border-sidebar-border px-4 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex size-8 items-center justify-center border border-sidebar-border bg-sidebar-accent">
              <ShieldCheck className="size-4" />
            </div>
            <div className="leading-tight">
              <div className="text-sm font-semibold">pkit</div>
              <div className="text-[10px] text-muted-foreground">
                local PKI
              </div>
            </div>
          </div>
          <Button
            variant="ghost"
            size="icon-sm"
            className="md:hidden"
            onClick={() => setNavOpen(false)}
            aria-label="Close navigation"
          >
            <X />
          </Button>
        </div>

        <nav className="flex-1 overflow-y-auto p-2">
          <div className="grid gap-0.5">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const selected = active === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => navigate(item.key)}
                  className={`flex w-full items-center gap-2.5 px-2.5 py-2 text-left text-xs transition-colors ${
                    selected
                      ? "bg-sidebar-accent text-sidebar-accent-foreground"
                      : "text-muted-foreground hover:bg-sidebar-accent/60 hover:text-sidebar-foreground"
                  }`}
                >
                  <Icon className="size-3.5 shrink-0" />
                  {item.label}
                </button>
              );
            })}
          </div>
        </nav>

        <div className="grid gap-1 border-t border-sidebar-border p-2">
          <Button
            variant="ghost"
            size="sm"
            className="justify-start"
            onClick={() => setDark(toggleTheme())}
            title="Toggle theme"
          >
            {dark ? <Sun /> : <Moon />}
            Toggle theme
          </Button>
          <Button
            variant="outline"
            size="sm"
            className="justify-start"
            onClick={onLock}
          >
            <Lock />
            Lock keystore
          </Button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between gap-2 border-b border-border bg-background px-3 py-2 md:hidden">
          <div className="flex min-w-0 items-center gap-2">
            <Button
              variant="ghost"
              size="icon-sm"
              onClick={() => setNavOpen(true)}
              aria-label="Open navigation"
            >
              <Menu />
            </Button>
            <span className="truncate text-xs font-medium">{activeLabel}</span>
          </div>
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={onLock}
            aria-label="Lock keystore"
          >
            <Lock />
          </Button>
        </header>

        <main className="min-w-0 flex-1 overflow-y-auto">
          <div className="mx-auto w-full max-w-7xl p-3 sm:p-4 lg:p-6">
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
