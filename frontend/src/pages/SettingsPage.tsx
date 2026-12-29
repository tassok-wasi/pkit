import { useCallback, useEffect, useState } from "react";
import { KeyRound, RefreshCw, RotateCcw, Settings2 } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useConfirm } from "@/components/ConfirmProvider";
import { ErrorBanner, PageTitle } from "@/components/Page";
import { errorMessage, Svc, gui } from "@/lib/api";
import { formatDate } from "@/lib/format";

export function SettingsPage() {
  const confirm = useConfirm();
  const [items, setItems] = useState<Svc.SettingDetail[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [editing, setEditing] = useState<Svc.SettingDetail | null>(null);
  const [passwordOpen, setPasswordOpen] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setItems((await gui.ListSettingDetails()) ?? []);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="grid gap-4">
      <PageTitle
        title="Settings"
        description="Keystore-scoped defaults for CRL validity, renewal, expiry warnings, and GUI auto-lock."
        action={
          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => void load()}
              disabled={loading}
            >
              <RefreshCw />
              Refresh
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => setPasswordOpen(true)}
            >
              <KeyRound />
              Change password
            </Button>
          </div>
        }
      />

      <ErrorBanner message={error} />

      <Card>
        <CardContent className="p-0">
          <Table className="min-w-[760px]">
            <TableHeader>
              <TableRow>
                <TableHead className="w-48">Key</TableHead>
                <TableHead className="w-36">Value</TableHead>
                <TableHead className="w-16">Type</TableHead>
                <TableHead>Description</TableHead>
                <TableHead className="w-44 whitespace-nowrap">
                  Updated
                </TableHead>
                <TableHead className="w-28 text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className="py-8 text-center text-muted-foreground"
                  >
                    {loading ? "Loading settings..." : "No settings found."}
                  </TableCell>
                </TableRow>
              ) : (
                items.map((item) => (
                  <TableRow key={item.key}>
                    <TableCell className="align-top font-mono text-[11px] break-all">
                      {item.key}
                    </TableCell>
                    <TableCell className="align-top">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium wrap-break-word">
                          {item.value}
                        </span>
                        {item.is_default && (
                          <Badge variant="outline">default</Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="align-top whitespace-nowrap">
                      {item.type || "string"}
                    </TableCell>
                    <TableCell className="max-w-80 align-top text-muted-foreground whitespace-normal wrap-break-word">
                      {item.description || "—"}
                    </TableCell>
                    <TableCell className="align-top whitespace-nowrap">
                      {formatDate(item.updated_at)}
                    </TableCell>
                    <TableCell className="align-top text-right">
                      <div className="flex justify-end gap-1">
                        <Button
                          size="xs"
                          variant="outline"
                          onClick={() => setEditing(item)}
                        >
                          <Settings2 />
                          Edit
                        </Button>
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={item.is_default}
                          title="Reset to default"
                          onClick={() => {
                            void (async () => {
                              if (
                                !(await confirm({
                                  title: "Reset setting",
                                  description: `Reset "${item.key}" to its default value?`,
                                  confirmLabel: "Reset",
                                  destructive: true,
                                }))
                              )
                                return;
                              try {
                                await gui.DeleteSetting(item.key);
                                toast.success("Setting reset");
                                await load();
                              } catch (error) {
                                toast.error(errorMessage(error));
                              }
                            })();
                          }}
                        >
                          <RotateCcw />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <EditSettingDialog
        setting={editing}
        onOpenChange={(open) => !open && setEditing(null)}
        onSaved={() => void load()}
      />

      <ChangePasswordDialog
        open={passwordOpen}
        onOpenChange={setPasswordOpen}
      />
    </div>
  );
}

function EditSettingDialog({
  setting,
  onOpenChange,
  onSaved,
}: {
  setting: Svc.SettingDetail | null;
  onOpenChange: (open: boolean) => void;
  onSaved: () => void;
}) {
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (setting) setValue(setting.value);
  }, [setting]);

  const submit = async () => {
    if (!setting) return;
    setBusy(true);
    try {
      await gui.SetSettingDetail(setting.key, value.trim());
      toast.success("Setting saved");
      onOpenChange(false);
      onSaved();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={setting !== null} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Edit setting</DialogTitle>
          <DialogDescription>
            <span className="font-mono">{setting?.key}</span>
            {setting?.description ? ` — ${setting.description}` : ""}
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-1.5">
          <Label htmlFor="setting-value">Value</Label>
          <Input
            id="setting-value"
            value={value}
            onChange={(event) => setValue(event.target.value)}
            autoFocus
          />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy}>
            {busy ? "Saving..." : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ChangePasswordDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [oldPassword, setOldPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) {
      setOldPassword("");
      setNewPassword("");
      setConfirm("");
    }
  }, [open]);

  const submit = async () => {
    if (!oldPassword || !newPassword) {
      toast.error("Both current and new passwords are required");
      return;
    }
    if (newPassword !== confirm) {
      toast.error("New passwords do not match");
      return;
    }
    setBusy(true);
    try {
      await gui.ChangeKeystorePassword(oldPassword, newPassword);
      toast.success("Keystore password changed");
      onOpenChange(false);
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Change keystore password</DialogTitle>
          <DialogDescription>
            Re-wraps the data encryption key with a new password-derived key.
            Encrypted data is not re-encrypted.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor="old-password">Current password</Label>
            <Input
              id="old-password"
              type="password"
              value={oldPassword}
              onChange={(event) => setOldPassword(event.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="new-password">New password</Label>
            <Input
              id="new-password"
              type="password"
              value={newPassword}
              onChange={(event) => setNewPassword(event.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="confirm-password">Confirm new password</Label>
            <Input
              id="confirm-password"
              type="password"
              value={confirm}
              onChange={(event) => setConfirm(event.target.value)}
            />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy}>
            {busy ? "Changing..." : "Change password"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
