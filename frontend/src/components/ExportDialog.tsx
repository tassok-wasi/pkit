import { useEffect, useState } from "react";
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
  onExport: (
    format: string,
    options: { trustOnly: boolean; passphrase: string },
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
  onExport,
}: Props) {
  const [format, setFormat] = useState(defaultFormat ?? formats[0]);
  const [trustOnly, setTrustOnly] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ArtifactLike[]>([]);

  useEffect(() => {
    if (open) {
      setFormat(defaultFormat ?? formats[0]);
      setTrustOnly(false);
      setPassphrase("");
      setResult([]);
    }
    // Reset only when the dialog opens (or its initial format changes), not on
    // every parent render caused by inline formats arrays.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, defaultFormat]);

  const handleExport = async () => {
    setBusy(true);
    try {
      const output = await onExport(format, { trustOnly, passphrase });
      const artifacts = Array.isArray(output) ? output : [output];
      setResult(artifacts);
      toast.success("Export rendered");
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
              onValueChange={(value) => setFormat(value ?? formats[0])}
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
              <input
                type="checkbox"
                checked={trustOnly}
                onChange={(event) => setTrustOnly(event.target.checked)}
              />
              Export CA trust chain only (exclude leaf)
            </label>
          )}

          {showPassphrase && (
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

          {result.length > 0 && (
            <div className="grid gap-2 border border-border p-3">
              <div className="text-xs font-medium text-muted-foreground">
                Rendered artifacts
              </div>
              {result.map((artifact) => (
                <div
                  key={artifact.filename}
                  className="flex items-center justify-between gap-2 text-xs"
                >
                  <span className="truncate">{artifact.filename}</span>
                  <div className="flex gap-1">
                    <Button
                      size="xs"
                      variant="outline"
                      onClick={() => downloadArtifact(artifact)}
                      title="Download"
                    >
                      <Download />
                      Download
                    </Button>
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
                      title="Copy content"
                    >
                      <Copy />
                      Copy
                    </Button>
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
          <Button onClick={handleExport} disabled={busy}>
            {busy ? "Rendering..." : "Render export"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
