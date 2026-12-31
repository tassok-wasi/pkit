import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { AppShell, type PageKey } from "@/components/AppShell";
import { ConfirmProvider } from "@/components/ConfirmProvider";
import { KeystoreGate } from "@/components/KeystoreGate";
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

function AppContent() {
  const [loading, setLoading] = useState(true);
  const [initialized, setInitialized] = useState(false);
  const [unlocked, setUnlocked] = useState(false);
  const [active, setActive] = useState<PageKey>("overview");
  const [loadError, setLoadError] = useState("");
  const manualLock = useRef(false);
  const seenNotifications = useRef(new Set<string>());

  useEffect(() => {
    void (async () => {
      try {
        setInitialized(await gui.IsKeystoreInitialized());
      } catch (error) {
        setLoadError(errorMessage(error));
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  const lock = async () => {
    manualLock.current = true;
    try {
      await gui.LockKeystore();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setUnlocked(false);
    }
  };

  // Report user activity to the backend idle timer (throttled to avoid IPC
  // chatter on mousemove).
  useEffect(() => {
    if (!unlocked) return;
    let lastSignal = 0;
    const signal = () => {
      const now = Date.now();
      if (now - lastSignal < 5000) return;
      lastSignal = now;
      void gui.TouchActivity();
    };
    const events = [
      "pointerdown",
      "keydown",
      "wheel",
      "touchstart",
      "scroll",
      "mousemove",
    ];
    events.forEach((name) =>
      window.addEventListener(name, signal, { passive: true }),
    );
    signal();
    return () => {
      events.forEach((name) => window.removeEventListener(name, signal));
    };
  }, [unlocked]);

  // Poll background maintenance notifications while the GUI is unlocked and
  // show each notification once per session.
  useEffect(() => {
    if (!unlocked) return;
    const check = async () => {
      try {
        const items = await gui.GetNotifications();
        for (const item of items ?? []) {
          const key = item.key || `${item.kind}:${item.entity_id}:${item.message}`;
          if (seenNotifications.current.has(key)) continue;
          seenNotifications.current.add(key);
          if (item.severity === "error") {
            toast.error(item.message);
          } else if (item.severity === "warning") {
            toast.warning(item.message);
          } else {
            toast.info(item.message);
          }
        }
      } catch {
        // Ignore transient IPC errors while the window is closing.
      }
    };
    void check();
    const id = window.setInterval(() => void check(), 30000);
    return () => window.clearInterval(id);
  }, [unlocked]);

  // Detect backend auto-lock (or any external lock) and return to KeystoreGate.
  useEffect(() => {
    if (!unlocked) return;
    const id = window.setInterval(() => {
      void (async () => {
        try {
          const isUnlocked = await gui.IsKeystoreUnlocked();
          if (!isUnlocked) {
            if (!manualLock.current) {
              toast.info("Keystore locked automatically after inactivity");
            }
            setUnlocked(false);
          }
        } catch {
          // Ignore transient IPC errors while the window is closing.
        }
      })();
    }, 3000);
    return () => window.clearInterval(id);
  }, [unlocked]);

  if (loading) {
    return (
      <div className="flex min-h-dvh items-center justify-center bg-background text-xs text-muted-foreground">
        Loading pkit...
      </div>
    );
  }

  if (loadError) {
    return (
      <div className="flex min-h-dvh items-center justify-center bg-background p-6">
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
        <KeystoreGate
          initialized={initialized}
          onInitializedChange={setInitialized}
          onUnlocked={() => {
            manualLock.current = false;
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

function App() {
  return (
    <ConfirmProvider>
      <AppContent />
    </ConfirmProvider>
  );
}

export default App;
