import { useState, type ReactNode } from "react";
import {
  Award,
  DatabaseBackup,
  FileSignature,
  KeyRound,
  LayoutDashboard,
  ListX,
  Lock,
  Moon,
  ScrollText,
  Settings,
  ShieldCheck,
  Sun,
  LayoutTemplate,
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

  return (
    <div className="flex h-screen overflow-hidden bg-background text-foreground">
      <aside className="flex w-56 shrink-0 flex-col border-r border-border bg-sidebar text-sidebar-foreground">
        <div className="flex items-center gap-2.5 border-b border-sidebar-border px-4 py-4">
          <div className="flex size-8 items-center justify-center border border-sidebar-border bg-sidebar-accent">
            <ShieldCheck className="size-4" />
          </div>
          <div className="leading-tight">
            <div className="text-sm font-semibold">pkit</div>
            <div className="text-[10px] text-muted-foreground">local PKI</div>
          </div>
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
                  onClick={() => onNavigate(item.key)}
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
            Lock vault
          </Button>
        </div>
      </aside>

      <main className="min-w-0 flex-1 overflow-y-auto">
        <div className="mx-auto max-w-7xl p-6">{children}</div>
      </main>
    </div>
  );
}
