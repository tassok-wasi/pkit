import { useEffect, useState } from "react";
import { Checkbox } from "@/components/ui/checkbox";
import { Download, Copy } from "lucide-react";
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
  copyArtifact,
  downloadArtifact,
  errorMessage,
  isTextArtifact,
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
  onExport: (
    format: string,
    options: { trustOnly: boolean; passphrase: string; encrypt: boolean },
  ) => Promise<ExportResult>;
  // Called only after the user actually triggers a file download so audit
  // records reflect real exports rather than preview renders.
  onDownload?: (artifact: ArtifactLike) => void | Promise<void>;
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
  onExport,
  onDownload,
}: Props) {
  const [format, setFormat] = useState(defaultFormat ?? formats[0]);
  const [trustOnly, setTrustOnly] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [encrypt, setEncrypt] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ArtifactLike[]>([]);

  useEffect(() => {
    if (open) {
      setFormat(defaultFormat ?? formats[0]);
      setTrustOnly(false);
      setPassphrase("");
      setEncrypt(false);
      setResult([]);
    }
    // Reset only when the dialog opens (or its initial format changes), not on
    // every parent render caused by inline formats arrays.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, defaultFormat]);

  // Drop rendered artifacts whenever the parameters that produced them change,
  // so a stale PEM artifact is never presented as if it matched a new format.
  useEffect(() => {
    setResult([]);
  }, [format, trustOnly, passphrase, encrypt]);

  const handleExport = async () => {
    setBusy(true);
    setResult([]);
    try {
      const output = await onExport(format, { trustOnly, passphrase, encrypt });
      const artifacts = Array.isArray(output) ? output : [output];
      setResult(artifacts);
      toast.success("Export rendered");
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setBusy(false);
    }
  };

  const handleDownload = async (artifact: ArtifactLike) => {
    try {
      downloadArtifact(artifact);
      await onDownload?.(artifact);
    } catch (error) {
      toast.error(errorMessage(error));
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
                setResult([]);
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

          {result.length > 0 && (
            <div className="grid gap-2 border border-border p-3">
              <div className="text-xs font-medium text-muted-foreground">
                Rendered artifacts
              </div>
              {result.map((artifact) => (
                <div
                  key={artifact.filename}
                  className="flex flex-wrap items-center justify-between gap-2 text-xs"
                >
                  <span className="min-w-0 break-all">{artifact.filename}</span>
                  <div className="flex gap-1">
                    <Button
                      size="xs"
                      variant="outline"
                      onClick={() => void handleDownload(artifact)}
                      title="Download"
                    >
                      <Download />
                      Download
                    </Button>
                    {isTextArtifact(artifact) && artifact.content && (
                      <Button
                        size="xs"
                        variant="outline"
                        onClick={async () => {
                          try {
                            await copyArtifact(artifact);
                            toast.success("Copied to clipboard");
                          } catch (error) {
                            toast.error(errorMessage(error));
                          }
                        }}
                        title="Copy text content"
                      >
                        <Copy />
                        Copy
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Close
          </Button>
          <Button
            onClick={handleExport}
            disabled={busy || (encrypt && !passphrase)}
          >
            {busy ? "Rendering..." : "Render export"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
