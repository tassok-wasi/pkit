import { useEffect, useState } from "react";
import { toast } from "sonner";
import { AppShell, type PageKey } from "@/components/AppShell";
import { VaultGate } from "@/components/VaultGate";
import { Toaster } from "@/components/ui/sonner";
import { errorMessage, gui } from "@/lib/api";
import { AuditPage } from "@/pages/AuditPage";
import { BackupsPage } from "@/pages/BackupsPage";
import { CRLsPage } from "@/pages/CRLsPage";
import { CSRsPage } from "@/pages/CSRsPage";
import { CertificatesPage } from "@/pages/CertificatesPage";
import { KeysPage } from "@/pages/KeysPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { TemplatesPage } from "@/pages/TemplatesPage";

function App() {
  const [loading, setLoading] = useState(true);
  const [initialized, setInitialized] = useState(false);
  const [unlocked, setUnlocked] = useState(false);
  const [active, setActive] = useState<PageKey>("overview");
  const [loadError, setLoadError] = useState("");

  useEffect(() => {
    void (async () => {
      try {
        setInitialized(await gui.IsVaultInitialized());
      } catch (error) {
        setLoadError(errorMessage(error));
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  const lock = async () => {
    try {
      await gui.LockVault();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setUnlocked(false);
    }
  };

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background text-xs text-muted-foreground">
        Loading pkit...
      </div>
    );
  }

  if (loadError) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <div className="max-w-md border border-destructive/40 bg-destructive/10 p-4 text-xs text-destructive">
          Failed to initialize application: {loadError}
        </div>
        <Toaster />
      </div>
    );
  }

  if (!unlocked) {
    return (
      <>
        <VaultGate
          initialized={initialized}
          onUnlocked={() => {
            setInitialized(true);
            setUnlocked(true);
            setActive("overview");
          }}
        />
        <Toaster />
      </>
    );
  }

  return (
    <>
      <AppShell
        active={active}
        onNavigate={setActive}
        onLock={() => void lock()}
      >
        {active === "overview" && <OverviewPage onNavigate={setActive} />}
        {active === "keys" && <KeysPage />}
        {active === "certificates" && <CertificatesPage />}
        {active === "csrs" && <CSRsPage />}
        {active === "crls" && <CRLsPage />}
        {active === "templates" && <TemplatesPage />}
        {active === "audit" && <AuditPage />}
        {active === "backups" && <BackupsPage onLock={() => void lock()} />}
        {active === "settings" && <SettingsPage />}
      </AppShell>
      <Toaster />
    </>
  );
}

export default App;
