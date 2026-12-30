import { useState } from "react";
import {
  Eye,
  EyeOff,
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { errorMessage, gui } from "@/lib/api";
import { isDark, toggleTheme } from "@/lib/theme";

type Props = {
  initialized: boolean;
  onUnlocked: () => void;
};

export function KeystoreGate({ initialized, onUnlocked }: Props) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const [dark, setDark] = useState(() => isDark());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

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
                : "Choose a password to protect the local data encryption key stored in ~/.pkit/pkit.db."}
            </CardDescription>
          </CardHeader>
          <CardContent>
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
    </div>
  );
}
