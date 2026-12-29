import { useCallback, useEffect, useState } from "react";
import { Plus, RefreshCw, Trash2, KeyRound } from "lucide-react";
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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ExportDialog } from "@/components/ExportDialog";
import { Pagination } from "@/components/Pagination";
import { Info, PageTitle } from "@/components/Page";
import { errorMessage, Svc, gui, request } from "@/lib/api";
import { formatDate, KEY_TYPES, statusTone } from "@/lib/format";

const PAGE_SIZE = 25;
const KEY_STATUSES = ["ACTIVE", "COMPROMISED", "ARCHIVED", "DESTROYED"];

export function KeysPage() {
  const [items, setItems] = useState<Svc.KeySummary[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [status, setStatus] = useState("ALL");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [generateOpen, setGenerateOpen] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [exportId, setExportId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const page = await gui.QueryKeys(
        request<Svc.ListKeysRequest>({
          limit: PAGE_SIZE,
          offset,
          status: status === "ALL" ? "" : status,
          sort_by: "created_at",
          sort_dir: "desc",
        }),
      );
      setItems(page.items ?? []);
      setTotal(page.total ?? 0);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [offset, status]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="grid gap-4">
      <PageTitle
        title="Keys"
        description="Key pairs stored in the vault. Private key material is encrypted at rest."
        action={
          <div className="flex gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => void load()}
              disabled={loading}
            >
              <RefreshCw />
              Refresh
            </Button>
            <Button size="sm" onClick={() => setGenerateOpen(true)}>
              <Plus />
              Generate key
            </Button>
          </div>
        }
      />

      <div className="flex items-center gap-2">
        <Select
          items={[
            { value: "ALL", label: "All statuses" },
            ...KEY_STATUSES.map((item) => ({ value: item, label: item })),
          ]}
          value={status}
          onValueChange={(value) => {
            setOffset(0);
            setStatus(value ?? "ALL");
          }}
        >
          <SelectTrigger className="w-40">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ALL">All statuses</SelectItem>
            {KEY_STATUSES.map((item) => (
              <SelectItem key={item} value={item}>
                {item}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {error && (
        <div className="border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {error}
        </div>
      )}

      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Algorithm</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Fingerprint</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className="py-8 text-center text-muted-foreground"
                  >
                    {loading ? "Loading keys..." : "No keys found."}
                  </TableCell>
                </TableRow>
              ) : (
                items.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell>
                      <div className="font-medium">{item.name}</div>
                      <div className="font-mono text-[10px] text-muted-foreground">
                        {item.id}
                      </div>
                    </TableCell>
                    <TableCell>{item.algorithm}</TableCell>
                    <TableCell>
                      <Badge variant={statusTone(item.status)}>
                        {item.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="max-w-48 truncate font-mono text-[10px] text-muted-foreground">
                      {item.public_key_fingerprint || "—"}
                    </TableCell>
                    <TableCell>{formatDate(item.created_at)}</TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-1">
                        <Button
                          size="xs"
                          variant="outline"
                          onClick={() => setSelectedId(item.id)}
                        >
                          Details
                        </Button>
                        <Button
                          size="xs"
                          variant="ghost"
                          onClick={() => setExportId(item.id)}
                        >
                          Export
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <Pagination
            total={total}
            limit={PAGE_SIZE}
            offset={offset}
            onOffsetChange={setOffset}
          />
        </CardContent>
      </Card>

      <GenerateKeyDialog
        open={generateOpen}
        onOpenChange={setGenerateOpen}
        onCreated={() => {
          setOffset(0);
          void load();
        }}
      />

      <KeyDetailDialog
        keyId={selectedId}
        onOpenChange={(open) => !open && setSelectedId(null)}
        onChanged={() => void load()}
      />

      <ExportDialog
        open={exportId !== null}
        onOpenChange={(open) => !open && setExportId(null)}
        title="Export key pair"
        description="The private key export is decrypted only after explicit confirmation."
        formats={["pem", "der"]}
        onExport={async (format) => {
          if (!exportId) throw new Error("No key selected");
          const [privateArtifact, publicArtifact] = await gui.RenderKey(
            request<Svc.ExportKeyRequest>({
              id: exportId,
              format,
              blob: false,
            }),
          );
          await gui.RecordExport("key", exportId, format);
          return [privateArtifact, publicArtifact];
        }}
      />
    </div>
  );
}

function GenerateKeyDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: () => void;
}) {
  const [name, setName] = useState("");
  const [keyType, setKeyType] = useState("ecdsa-256");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) {
      setName("");
      setKeyType("ecdsa-256");
    }
  }, [open]);

  const submit = async () => {
    setBusy(true);
    try {
      await gui.GenerateKeyDetail(
        request<Svc.GenerateKeyRequest>({ name, key_type: keyType }),
      );
      toast.success("Key generated");
      onOpenChange(false);
      onCreated();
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
          <DialogTitle>Generate key pair</DialogTitle>
          <DialogDescription>
            Creates a new key pair and encrypts it with the vault DEK.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor="key-name">Name *</Label>
            <Input
              id="key-name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              placeholder="e.g. root-ca-key-2026"
            />
          </div>
          <div className="grid gap-1.5">
            <Label>Key type</Label>
            <Select
              items={KEY_TYPES}
              value={keyType}
              onValueChange={(value) => setKeyType(value ?? "ecdsa-256")}
            >
              <SelectTrigger className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {KEY_TYPES.map((item) => (
                  <SelectItem key={item.value} value={item.value}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy || !name.trim()}>
            {busy ? "Generating..." : "Generate"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function KeyDetailDialog({
  keyId,
  onOpenChange,
  onChanged,
}: {
  keyId: string | null;
  onOpenChange: (open: boolean) => void;
  onChanged: () => void;
}) {
  const [detail, setDetail] = useState<Svc.KeyDetail | null>(null);
  const [renameTo, setRenameTo] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!keyId) return;
    try {
      const data = await gui.GetKeyDetail(keyId);
      setDetail(data);
      setRenameTo(data.name);
    } catch (error) {
      toast.error(errorMessage(error));
    }
  }, [keyId]);

  useEffect(() => {
    if (keyId) void load();
    else setDetail(null);
  }, [keyId, load]);

  const run = async (action: () => Promise<void>, success: string) => {
    setBusy(true);
    try {
      await action();
      toast.success(success);
      await load();
      onChanged();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setBusy(false);
    }
  };

  const statusOptions = detail ? KEY_STATUSES : [];

  return (
    <Dialog open={keyId !== null} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <KeyRound className="size-4" />
            {detail?.name ?? "Key details"}
          </DialogTitle>
          <DialogDescription>
            Inspect key metadata and lifecycle state.
          </DialogDescription>
        </DialogHeader>

        {!detail ? (
          <div className="text-xs text-muted-foreground">Loading...</div>
        ) : (
          <div className="grid gap-4">
            <div className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
              <Info label="ID" value={detail.id} mono />
              <Info label="Algorithm" value={detail.algorithm} />
              <Info label="Key type" value={detail.key_type || "—"} />
              <Info label="Curve" value={detail.curve || "—"} />
              <Info
                label="Key size"
                value={detail.key_size ? String(detail.key_size) : "—"}
              />
              <Info label="Status" value={detail.status} />
              <Info label="Created" value={formatDate(detail.created_at)} />
              <Info
                label="Status changed"
                value={formatDate(detail.status_changed_at)}
              />
              <Info
                label="Fingerprint"
                value={detail.public_key_fingerprint || "—"}
                mono
              />
              <Info
                label="Private key"
                value={detail.has_private_key ? "Stored" : "None"}
              />
            </div>

            <div className="border border-border p-3">
              <div className="mb-1.5 text-xs font-medium text-muted-foreground">
                Public key PEM
              </div>
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all text-[10px]">
                {detail.public_key_pem}
              </pre>
            </div>

            <div className="grid gap-3 border border-border p-3">
              <div className="grid gap-1.5">
                <Label htmlFor="key-rename">Rename</Label>
                <div className="flex gap-2">
                  <Input
                    id="key-rename"
                    value={renameTo}
                    onChange={(event) => setRenameTo(event.target.value)}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={
                      busy || !renameTo.trim() || renameTo === detail.name
                    }
                    onClick={() =>
                      void run(
                        () => gui.RenameKey(detail.id, renameTo.trim()),
                        "Key renamed",
                      )
                    }
                  >
                    Save
                  </Button>
                </div>
              </div>
              <div className="grid gap-1.5">
                <Label>Update status</Label>
                <div className="flex flex-wrap gap-1.5">
                  {statusOptions.map((status) => (
                    <Button
                      key={status}
                      size="xs"
                      variant={status === detail.status ? "default" : "outline"}
                      disabled={busy || status === detail.status}
                      onClick={() =>
                        void run(async () => {
                          await gui.UpdateKeyStatus(detail.id, status);
                        }, `Key marked ${status}`)
                      }
                    >
                      {status}
                    </Button>
                  ))}
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() =>
                    void run(async () => {
                      await gui.VerifyKey(detail.id);
                    }, "Key pair verified")
                  }
                >
                  Verify key pair
                </Button>
                <Button
                  size="sm"
                  variant="destructive"
                  disabled={busy}
                  onClick={() => {
                    if (
                      !window.confirm(
                        `Delete key "${detail.name}"? This cannot be undone.`,
                      )
                    )
                      return;
                    void (async () => {
                      setBusy(true);
                      try {
                        await gui.DeleteKey(detail.id);
                        toast.success("Key deleted");
                        onOpenChange(false);
                        onChanged();
                      } catch (error) {
                        toast.error(errorMessage(error));
                      } finally {
                        setBusy(false);
                      }
                    })();
                  }}
                >
                  <Trash2 />
                  Delete
                </Button>
              </div>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
