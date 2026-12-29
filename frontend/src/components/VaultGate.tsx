import { useState } from "react";
import { KeyRound, LockKeyhole, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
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

type Props = {
  initialized: boolean;
  onUnlocked: () => void;
};

export function VaultGate({ initialized, onUnlocked }: Props) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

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
        await gui.UnlockVault(password);
        toast.success("Vault unlocked");
      } else {
        await gui.InitializeVault(password);
        toast.success("Vault initialized");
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
    <div className="flex min-h-screen items-center justify-center bg-background p-6">
      <div className="w-full max-w-md">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex size-10 items-center justify-center border border-border bg-card">
            <ShieldCheck className="size-5" />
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
            <CardTitle className="flex items-center gap-2">
              {initialized ? (
                <LockKeyhole className="size-4" />
              ) : (
                <KeyRound className="size-4" />
              )}
              {initialized ? "Unlock vault" : "Create vault"}
            </CardTitle>
            <CardDescription>
              {initialized
                ? "Enter your vault password to decrypt the local encryption key."
                : "Choose a password to protect the local encryption key stored in ~/.pkit/pkit.db."}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form className="grid gap-3" onSubmit={handleSubmit}>
              <div className="grid gap-1.5">
                <Label htmlFor="vault-password">Password</Label>
                <Input
                  id="vault-password"
                  type="password"
                  autoFocus
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  placeholder="Vault password"
                />
              </div>
              {!initialized && (
                <div className="grid gap-1.5">
                  <Label htmlFor="vault-confirm">Confirm password</Label>
                  <Input
                    id="vault-confirm"
                    type="password"
                    value={confirm}
                    onChange={(event) => setConfirm(event.target.value)}
                    placeholder="Repeat vault password"
                  />
                </div>
              )}
              {error && <p className="text-xs text-destructive">{error}</p>}
              <Button type="submit" disabled={busy} className="w-full">
                {busy
                  ? "Working..."
                  : initialized
                    ? "Unlock"
                    : "Initialize vault"}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
