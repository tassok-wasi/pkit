import { useEffect, useState } from "react";
import { Dialogs } from "@wailsio/runtime";
import { Checkbox } from "@/components/ui/checkbox";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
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
import {
  errorMessage,
  gui,
  Svc,
  type ArtifactLike,
} from "@/lib/api";

type ExportResult = ArtifactLike | ArtifactLike[];

type Props = {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  formats: string[];
  defaultFormat?: string;
  showTrustOnly?: boolean;
  showPassphrase?: boolean;
  showEncryptOption?: boolean;
  entityType: Svc.AuditEntityType;
  entityId?: string;
  onExport: (
    format: string,
    options: { trustOnly: boolean; passphrase: string; encrypt: boolean },
  ) => Promise<ExportResult>;
};

export function ExportDialog({
  open,
  onOpenChange,
  title,
  description,
  formats,
  defaultFormat,
  showTrustOnly = false,
  showPassphrase = false,
  showEncryptOption = false,
  entityType,
  entityId,
  onExport,
}: Props) {
  const [format, setFormat] = useState(defaultFormat ?? formats[0]);
  const [trustOnly, setTrustOnly] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [encrypt, setEncrypt] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) {
      setFormat(defaultFormat ?? formats[0]);
      setTrustOnly(false);
      setPassphrase("");
      setEncrypt(false);
    }
    // Reset only when the dialog opens (or its initial format changes), not on
    // every parent render caused by inline formats arrays.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, defaultFormat]);

  const handleExport = async () => {
    setBusy(true);
    try {
      const output = await onExport(format, { trustOnly, passphrase, encrypt });
      const artifacts = Array.isArray(output) ? output : [output];
      let saved = 0;
      let directory = "";
      for (const artifact of artifacts) {
        const ext = artifact.filename.includes(".")
          ? artifact.filename.split(".").pop()
          : "";
        const path = await Dialogs.SaveFile({
          Title: `Save ${artifact.filename}`,
          Filename: artifact.filename,
          Directory: directory || undefined,
          Filters: ext
            ? [
                {
                  DisplayName: `${ext.toUpperCase()} files`,
                  Pattern: `*.${ext}`,
                },
              ]
            : undefined,
          CanCreateDirectories: true,
        });
        if (!path) break;
        const separator = path.includes("\\") ? "\\" : "/";
        directory = path.slice(0, path.lastIndexOf(separator));
        await gui.WriteExportArtifact(
          entityType,
          entityId ?? "",
          path,
          artifact as Parameters<typeof gui.WriteExportArtifact>[3],
        );
        saved++;
      }
      if (saved > 0) {
        toast.success(
          saved === 1
            ? "Export saved"
            : `${saved} export files saved`,
        );
        onOpenChange(false);
      }
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          {description && <DialogDescription>{description}</DialogDescription>}
        </DialogHeader>

        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label>Format</Label>
            <Select
              items={formats.map((item) => ({
                value: item,
                label: item.toUpperCase(),
              }))}
              value={format}
              onValueChange={(value) => {
                setFormat(value ?? formats[0]);
              }}
            >
              <SelectTrigger className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {formats.map((item) => (
                  <SelectItem key={item} value={item}>
                    {item.toUpperCase()}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {showTrustOnly && (
            <label className="flex items-center gap-2 text-xs">
              <Checkbox
                checked={trustOnly}
                onCheckedChange={(checked) => setTrustOnly(checked)}
              />
              Export CA trust chain only (exclude leaf)
            </label>
          )}

          {showPassphrase && format === "pkcs12" && (
            <div className="grid gap-1.5">
              <Label htmlFor="export-passphrase">PKCS#12 passphrase</Label>
              <Input
                id="export-passphrase"
                type="password"
                value={passphrase}
                onChange={(event) => setPassphrase(event.target.value)}
              />
            </div>
          )}

          {showEncryptOption && (
            <div className="grid gap-2 border border-border p-3">
              <label className="flex items-center gap-2 text-xs">
                <Checkbox
                  checked={encrypt}
                  onCheckedChange={(checked) => setEncrypt(checked)}
                />
                Encrypt private key with passphrase (PKCS#8)
              </label>
              {encrypt && (
                <div className="grid gap-1.5">
                  <Label htmlFor="export-key-passphrase">Passphrase *</Label>
                  <Input
                    id="export-key-passphrase"
                    type="password"
                    value={passphrase}
                    onChange={(event) => setPassphrase(event.target.value)}
                    placeholder="Passphrase required to decrypt the key"
                  />
                  <p className="text-[10px] text-muted-foreground">
                    Exports a standard PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC)
                    encrypted PKCS#8 key. OpenSSL and other PKI tools can
                    decrypt it with this passphrase. The public key is exported
                    separately in the clear.
                  </p>
                </div>
              )}
            </div>
          )}

        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            onClick={handleExport}
            disabled={busy || (encrypt && !passphrase)}
          >
            {busy ? "Exporting..." : "Export"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
