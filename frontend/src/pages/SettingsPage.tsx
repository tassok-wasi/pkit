import { useCallback, useEffect, useMemo, useState } from "react";
import { KeyRound, RefreshCw, RotateCcw } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useConfirm } from "@/components/ConfirmProvider";
import { ErrorBanner, PageTitle } from "@/components/Page";
import { errorMessage, Svc, gui } from "@/lib/api";

const GROUPS: Array<{
  prefix: string;
  title: string;
  description: string;
}> = [
  {
    prefix: "certificate.",
    title: "Certificates",
    description: "Renewal window and key handling defaults.",
  },
  {
    prefix: "crl.",
    title: "Certificate revocation lists",
    description: "CRL validity and automatic generation.",
  },
  {
    prefix: "notifications.",
    title: "Notifications",
    description: "Expiry and pending request alerts.",
  },
  {
    prefix: "security.",
    title: "Security",
    description: "Keystore auto-lock behavior.",
  },
  {
    prefix: "background.",
    title: "Background maintenance",
    description: "Scheduled refresh, backup, and health-check intervals.",
  },
];

const LABELS: Record<string, string> = {
  "crl.default_validity_hours": "Default CRL validity",
  "crl.auto_generate_on_revoke": "Auto-generate CRL on revoke",
  "certificate.renewal_window_days": "Renewal window",
  "certificate.renewal_key_strategy": "Renewal key strategy",
  "notifications.expiry_warning_days": "Expiry warning threshold",
  "notifications.pending_csr_age_days": "Pending CSR age alert",
  "security.auto_lock_minutes": "Auto-lock inactivity timeout",
  "background.tick_interval_seconds": "Maintenance loop tick interval",
  "background.crl_refresh_interval_minutes": "CRL refresh interval",
  "background.renewal_interval_minutes": "Auto-renewal check interval",
  "background.notifications_interval_minutes": "Notification scan interval",
  "background.backup_interval_minutes": "Auto-backup interval",
  "background.health_check_interval_minutes": "Health check interval",
  "background.auto_backup_keep_count": "Backups to keep",
};

const UNITS: Array<[string, string]> = [
  ["_hours", "hours"],
  ["_days", "days"],
  ["_minutes", "minutes"],
  ["_seconds", "seconds"],
];

function labelFor(key: string): string {
  if (LABELS[key]) return LABELS[key];
  const suffix = key.includes(".") ? key.slice(key.lastIndexOf(".") + 1) : key;
  const words = suffix.replace(/_/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function unitFor(key: string): string | null {
  for (const [suffix, unit] of UNITS) {
    if (key.endsWith(suffix)) return unit;
  }
  return null;
}

function enumLabel(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

export function SettingsPage() {
  const confirm = useConfirm();
  const [items, setItems] = useState<Svc.SettingDetail[]>([]);
  const [defs, setDefs] = useState<Svc.SettingDefinition[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [passwordOpen, setPasswordOpen] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [details, definitions] = await Promise.all([
        gui.ListSettingDetails(),
        gui.SettingDefinitions(),
      ]);
      setItems(details ?? []);
      setDefs(definitions ?? []);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const defByKey = useMemo(() => {
    const map = new Map<string, Svc.SettingDefinition>();
    for (const def of defs) map.set(def.key, def);
    return map;
  }, [defs]);

  const grouped = useMemo(() => {
    const groups = GROUPS.map((group) => ({
      ...group,
      items: [] as Svc.SettingDetail[],
    }));
    const other: Svc.SettingDetail[] = [];
    for (const item of items) {
      const match = groups.find((group) => item.key.startsWith(group.prefix));
      if (match) match.items.push(item);
      else other.push(item);
    }
    const result = groups.filter((group) => group.items.length > 0);
    if (other.length > 0) {
      result.push({
        prefix: "",
        title: "Other",
        description: "Additional keystore settings.",
        items: other,
      });
    }
    return result;
  }, [items]);

  const save = useCallback(
    async (key: string, value: string) => {
      await gui.SetSettingDetail(key, value.trim());
      toast.success("Setting saved");
      await load();
    },
    [load],
  );

  const reset = useCallback(
    async (item: Svc.SettingDetail) => {
      if (
        !(await confirm({
          title: "Reset setting",
          description: `Reset "${labelFor(item.key)}" to its default value?`,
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
    },
    [confirm, load],
  );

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

      {items.length === 0 ? (
        <Card>
          <CardContent className="py-8 text-center text-muted-foreground">
            {loading ? "Loading settings..." : "No settings found."}
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4">
          {grouped.map((group) => (
            <Card key={group.title}>
              <CardHeader>
                <CardTitle>{group.title}</CardTitle>
                <CardDescription>{group.description}</CardDescription>
              </CardHeader>
              <CardContent className="p-0">
                <div className="divide-y divide-border border-t">
                  {group.items.map((item) => (
                    <SettingRow
                      key={item.key}
                      item={item}
                      def={defByKey.get(item.key)}
                      onSave={save}
                      onReset={reset}
                    />
                  ))}
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <ChangePasswordDialog
        open={passwordOpen}
        onOpenChange={setPasswordOpen}
      />
    </div>
  );
}

function SettingRow({
  item,
  def,
  onSave,
  onReset,
}: {
  item: Svc.SettingDetail;
  def?: Svc.SettingDefinition;
  onSave: (key: string, value: string) => Promise<void>;
  onReset: (item: Svc.SettingDetail) => Promise<void>;
}) {
  const [draft, setDraft] = useState(item.value);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setDraft(item.value);
  }, [item.value]);

  const type = (item.type || "string") as string;
  const unit = type === "int" ? unitFor(item.key) : null;
  const dirty = draft !== item.value;

  const persist = async (value: string) => {
    if (value === item.value) return;
    setBusy(true);
    try {
      await onSave(item.key, value);
    } catch (error) {
      toast.error(errorMessage(error));
      setDraft(item.value);
    } finally {
      setBusy(false);
    }
  };

  const label = labelFor(item.key);

  return (
    <div className="flex flex-col gap-2 px-(--card-spacing) py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-medium">{label}</span>
          {!item.is_default && <Badge variant="outline">modified</Badge>}
        </div>
        {item.description && (
          <p className="mt-0.5 text-xs text-muted-foreground">
            {item.description}
          </p>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-2">
        {type === "bool" ? (
          <label className="flex cursor-pointer items-center gap-2 text-xs">
            <Checkbox
              checked={item.value === "true"}
              disabled={busy}
              onCheckedChange={(checked) => {
                void persist(checked ? "true" : "false");
              }}
            />
            {item.value === "true" ? "Enabled" : "Disabled"}
          </label>
        ) : type === "enum" && def?.allowed && def.allowed.length > 0 ? (
          <Select
            items={def.allowed.map((value) => ({
              value,
              label: enumLabel(value),
            }))}
            value={item.value}
            onValueChange={(value) => {
              if (value) void persist(value);
            }}
            disabled={busy}
          >
            <SelectTrigger className="w-36">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {def.allowed.map((value) => (
                <SelectItem key={value} value={value}>
                  {enumLabel(value)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : (
          <div className={type === "int" ? "relative w-44" : "relative w-56"}>
            <Input
              className={unit ? "pr-24 text-right tabular-nums" : undefined}
              type={type === "int" ? "number" : "text"}
              min={type === "int" ? 0 : undefined}
              value={draft}
              disabled={busy}
              onChange={(event) => setDraft(event.target.value)}
              onStep={(value) => {
                setDraft(value);
                void persist(value);
              }}
              onBlur={() => {
                if (dirty) void persist(draft);
              }}
              onKeyDown={(event) => {
                if (event.key === "Enter" && dirty) {
                  event.currentTarget.blur();
                }
              }}
            />
            {unit && (
              <span className="pointer-events-none absolute inset-y-0 right-8 flex items-center text-[10px] text-muted-foreground">
                {unit}
              </span>
            )}
          </div>
        )}

        <Button
          size="xs"
          variant="ghost"
          className={item.is_default ? "invisible" : undefined}
          disabled={item.is_default || busy}
          title="Reset to default"
          onClick={() => void onReset(item)}
        >
          <RotateCcw />
        </Button>
      </div>
    </div>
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
