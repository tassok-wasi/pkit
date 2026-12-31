import { useEffect, useState } from "react";
import { Dialogs } from "@wailsio/runtime";
import {
  Database,
  Eye,
  EyeOff,
  FolderOpen,
  KeyRound,
  LockKeyhole,
  Moon,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { toast } from "sonner";
import { PkitLogo } from "@/components/PkitLogo";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { errorMessage, gui, Svc } from "@/lib/api";
import { isDark, toggleTheme } from "@/lib/theme";

type Props = {
  initialized: boolean;
  onInitializedChange: (initialized: boolean) => void;
  onUnlocked: () => void;
};

function directoryOf(path: string): string | undefined {
  const separator = path.includes("\\") ? "\\" : "/";
  const index = path.lastIndexOf(separator);
  if (index <= 0) return undefined;
  const directory = path.slice(0, index);
  return /^[A-Za-z]:$/.test(directory) ? directory + separator : directory;
}

export function KeystoreGate({
  initialized,
  onInitializedChange,
  onUnlocked,
}: Props) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const [dark, setDark] = useState(() => isDark());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [dbInfo, setDbInfo] = useState<Svc.DatabaseInfo | null>(null);
  const [dbInfoError, setDbInfoError] = useState("");
  const [dbDialogOpen, setDbDialogOpen] = useState(false);
  const [dbPath, setDbPath] = useState("");
  const [dbBusy, setDbBusy] = useState(false);
  const [dbError, setDbError] = useState("");

  const loadDatabaseInfo = async () => {
    try {
      const info = await gui.GetDatabaseInfo();
      setDbInfo(info);
      setDbInfoError("");
    } catch (err) {
      // Do not block the keystore gate if database metadata cannot be read.
      setDbInfoError(errorMessage(err));
      console.error("failed to load database info", err);
    }
  };

  useEffect(() => {
    void loadDatabaseInfo();
  }, []);

  const openDatabaseDialog = () => {
    setDbPath(dbInfo?.path ?? "");
    setDbError("");
    setDbDialogOpen(true);
  };

  const browseDatabase = async () => {
    setDbError("");
    try {
      const selected = await Dialogs.OpenFile({
        Title: "Choose pkit database",
        CanChooseFiles: true,
        CanChooseDirectories: false,
        ShowHiddenFiles: true,
        AllowsMultipleSelection: false,
        Filters: [
          { DisplayName: "pkit databases (*.db)", Pattern: "*.db" },
          { DisplayName: "All files", Pattern: "*" },
        ],
        Directory: dbPath ? directoryOf(dbPath) : directoryOf(dbInfo?.path ?? ""),
      });
      const chosen = Array.isArray(selected) ? selected[0] : selected;
      if (chosen) {
        setDbPath(chosen);
      }
    } catch (err) {
      setDbError(errorMessage(err));
    }
  };

  const refreshInitialized = async () => {
    const next = await gui.IsKeystoreInitialized();
    onInitializedChange(next);
    setPassword("");
    setConfirm("");
    setError("");
  };

  const refreshInitializedAfterSwitch = async () => {
    try {
      await refreshInitialized();
    } catch (err) {
      toast.error(
        `Database switched, but failed to refresh keystore state: ${errorMessage(err)}`,
      );
    }
  };

  const applyDatabase = async () => {
    const path = dbPath.trim();
    if (!path) {
      setDbError("Database path is required.");
      return;
    }
    setDbBusy(true);
    setDbError("");
    try {
      const info = await gui.SwitchDatabase(path);
      setDbInfo(info);
      setDbInfoError("");
      setDbDialogOpen(false);
      toast.success(`Using database ${info.path}`);
      await refreshInitializedAfterSwitch();
    } catch (err) {
      setDbError(errorMessage(err));
    } finally {
      setDbBusy(false);
    }
  };

  const useDefaultDatabase = async () => {
    setDbBusy(true);
    setDbError("");
    try {
      const info = await gui.UseDefaultDatabase();
      setDbInfo(info);
      setDbInfoError("");
      setDbDialogOpen(false);
      toast.success(`Using default database ${info.path}`);
      await refreshInitializedAfterSwitch();
    } catch (err) {
      setDbError(errorMessage(err));
    } finally {
      setDbBusy(false);
    }
  };

  const trackCapsLock = (event: React.KeyboardEvent<HTMLInputElement>) => {
    setCapsLock(event.getModifierState?.("CapsLock") ?? false);
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError("");
    if (!password) {
      setError("Password is required.");
      return;
    }
    if (!initialized && password !== confirm) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      if (initialized) {
        await gui.UnlockKeystore(password);
        toast.success("Keystore unlocked");
      } else {
        await gui.InitializeKeystore(password);
        toast.success("Keystore initialized");
      }
      setPassword("");
      setConfirm("");
      onUnlocked();
    } catch (err) {
      const message = errorMessage(err);
      setError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="relative flex min-h-dvh items-center justify-center bg-background p-4 sm:p-6">
      <Button
        variant="ghost"
        size="sm"
        className="absolute top-4 right-4"
        onClick={() => setDark(toggleTheme())}
        title="Toggle theme"
      >
        {dark ? <Sun /> : <Moon />}
        {dark ? "Light" : "Dark"}
      </Button>

      <div className="w-full max-w-md">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex size-10 items-center justify-center border border-border bg-card">
            <PkitLogo className="size-6" />
          </div>
          <div>
            <h1 className="text-lg font-semibold tracking-tight">pkit</h1>
            <p className="text-xs text-muted-foreground">
              Local PKI management toolkit
            </p>
          </div>
        </div>

        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <CardTitle className="flex items-center gap-2">
                {initialized ? (
                  <LockKeyhole className="size-4" />
                ) : (
                  <KeyRound className="size-4" />
                )}
                {initialized ? "Keystore is locked" : "Create your keystore"}
              </CardTitle>
              <span className="border border-border px-2 py-0.5 text-[10px] uppercase tracking-wide text-muted-foreground">
                {initialized ? "Locked" : "First run"}
              </span>
            </div>
            <CardDescription>
              {initialized
                ? "Enter your keystore password to unwrap the local data encryption key and open pkit."
                : "Choose a password to protect the local data encryption key stored in the local pkit database."}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="mb-3 flex items-center justify-between gap-2 border border-border bg-muted/30 px-2 py-1.5 text-[11px]">
              <div className="min-w-0">
                <div className="text-muted-foreground">Database</div>
                <div
                  className="truncate font-mono"
                  title={dbInfo?.path ?? (dbInfoError || undefined)}
                >
                  {dbInfo?.path ??
                    (dbInfoError ? "Unavailable" : "Loading...")}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-1">
                {dbInfoError && !dbInfo && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    onClick={() => void loadDatabaseInfo()}
                    disabled={busy || dbBusy}
                  >
                    Retry
                  </Button>
                )}
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={openDatabaseDialog}
                  disabled={busy || dbBusy}
                >
                  <Database />
                  Change
                </Button>
              </div>
            </div>
            <form className="grid gap-3" onSubmit={handleSubmit}>
              <div className="grid gap-1.5">
                <Label htmlFor="keystore-password">Password</Label>
                <div className="relative">
                  <Input
                    id="keystore-password"
                    type={showPassword ? "text" : "password"}
                    autoFocus
                    autoComplete={
                      initialized ? "current-password" : "new-password"
                    }
                    spellCheck={false}
                    className="pr-9"
                    value={password}
                    onChange={(event) => {
                      setPassword(event.target.value);
                      if (error) setError("");
                    }}
                    onKeyDown={trackCapsLock}
                    onKeyUp={trackCapsLock}
                    placeholder="Keystore password"
                    disabled={busy}
                  />
                  <button
                    type="button"
                    className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                    onClick={() => setShowPassword((value) => !value)}
                    aria-label={
                      showPassword ? "Hide password" : "Show password"
                    }
                    title={showPassword ? "Hide password" : "Show password"}
                  >
                    {showPassword ? (
                      <EyeOff className="size-3.5" />
                    ) : (
                      <Eye className="size-3.5" />
                    )}
                  </button>
                </div>
              </div>
              {capsLock && (
                <p className="text-[11px] text-amber-500">Caps Lock is on.</p>
              )}
              {!initialized && (
                <div className="grid gap-1.5">
                  <Label htmlFor="keystore-confirm">Confirm password</Label>
                  <Input
                    id="keystore-confirm"
                    type={showPassword ? "text" : "password"}
                    autoComplete="new-password"
                    spellCheck={false}
                    value={confirm}
                    onChange={(event) => {
                      setConfirm(event.target.value);
                      if (error) setError("");
                    }}
                    onKeyDown={trackCapsLock}
                    onKeyUp={trackCapsLock}
                    placeholder="Repeat keystore password"
                    disabled={busy}
                  />
                </div>
              )}
              {!initialized && (
                <p className="text-[11px] text-muted-foreground">
                  Use a strong password you can remember. The password is never
                  stored, and it cannot be recovered if lost.
                </p>
              )}
              {error && (
                <p className="border border-destructive/40 bg-destructive/10 px-2 py-1.5 text-xs text-destructive">
                  {error}
                </p>
              )}
              <Button type="submit" disabled={busy} className="w-full">
                {busy
                  ? initialized
                    ? "Unlocking..."
                    : "Initializing..."
                  : initialized
                    ? "Unlock keystore"
                    : "Initialize keystore"}
              </Button>
            </form>
          </CardContent>
        </Card>

        <div className="mt-4 flex items-center justify-center gap-1.5 text-[10px] text-muted-foreground">
          <ShieldCheck className="size-3" />
          Argon2id-wrapped DEK · fully offline · data stays on this machine
        </div>
      </div>

      <Dialog
        open={dbDialogOpen}
        onOpenChange={(open) => {
          if (!open && dbBusy) return;
          setDbDialogOpen(open);
        }}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Database location</DialogTitle>
            <DialogDescription>
              Choose an existing pkit database or enter a path where a new
              database should be created. This applies only to the desktop app;
              CLI commands keep their own --db/--home/PKIT_DB/PKIT_HOME settings.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            {dbInfo?.is_flatpak && (
              <div className="border border-border bg-muted/30 p-2 text-[11px] leading-relaxed text-muted-foreground">
                Flatpak is sandboxed. To use a host database such as{" "}
                <span className="font-mono">~/.pkit/pkit.db</span>, grant
                directory access outside the app and restart it:
                <div className="mt-1 overflow-x-auto font-mono text-foreground">
                  flatpak override --user --filesystem=~/.pkit:create{" "}
                  {dbInfo.flatpak_id}
                </div>
                Then enter the host path or browse to it here.
              </div>
            )}
            <div className="grid gap-1.5">
              <Label htmlFor="database-path">Database path</Label>
              <div className="flex gap-2">
                <Input
                  id="database-path"
                  className="font-mono"
                  value={dbPath}
                  onChange={(event) => {
                    setDbPath(event.target.value);
                    if (dbError) setDbError("");
                  }}
                  placeholder="/path/to/pkit.db"
                  spellCheck={false}
                  disabled={dbBusy}
                />
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => void browseDatabase()}
                  disabled={dbBusy}
                >
                  <FolderOpen />
                  Browse
                </Button>
              </div>
              {dbInfo?.default_path && (
                <p className="text-[11px] text-muted-foreground">
                  Default:{" "}
                  <span className="font-mono">{dbInfo.default_path}</span>
                </p>
              )}
              <p className="text-[11px] text-muted-foreground">
                If the file does not exist, pkit creates a new empty database
                there.
              </p>
            </div>
            {dbError && (
              <p className="border border-destructive/40 bg-destructive/10 px-2 py-1.5 text-xs text-destructive">
                {dbError}
              </p>
            )}
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => void useDefaultDatabase()}
              disabled={dbBusy}
            >
              Use default
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={() => setDbDialogOpen(false)}
              disabled={dbBusy}
            >
              Cancel
            </Button>
            <Button
              type="button"
              onClick={() => void applyDatabase()}
              disabled={dbBusy}
            >
              {dbBusy ? "Opening..." : "Open database"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
