import { useCallback, useEffect, useState } from "react";
import { useConfirm } from "@/components/ConfirmProvider";
import { Checkbox } from "@/components/ui/checkbox";
import { ListX, Plus, RefreshCw, Trash2, Upload } from "lucide-react";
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
import { Textarea } from "@/components/ui/textarea";
import { ExportDialog } from "@/components/ExportDialog";
import { Pagination } from "@/components/Pagination";
import { ErrorBanner, Info, PageTitle } from "@/components/Page";
import { errorMessage, Svc, gui, request } from "@/lib/api";
import { formatDate } from "@/lib/format";

const PAGE_SIZE = 25;

type IssuerOption = { id: string; name: string; type: string };

export function CRLsPage() {
  const confirm = useConfirm();
  const [items, setItems] = useState<Svc.CRLSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [generateOpen, setGenerateOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [exportId, setExportId] = useState<string | null>(null);
  const [checked, setChecked] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const page = await gui.QueryCRLs(
        request<Svc.ListCRLsRequest>({
          limit: PAGE_SIZE,
          offset,
          sort_by: "created_at",
          sort_dir: "desc",
        }),
      );
      setItems(page.items ?? []);
      setTotal(page.total ?? 0);
      setChecked([]);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [offset]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="grid gap-4">
      <PageTitle
        title="Certificate Revocation Lists"
        description="Generate, inspect, validate, and export signed CRLs."
        action={
          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => {
                void (async () => {
                  if (
                    !(await confirm({
                      title: "Regenerate expired CRLs",
                      description:
                        "Generate fresh CRLs for every issuer whose latest CRL has expired?",
                      confirmLabel: "Regenerate",
                    }))
                  )
                    return;
                  setBusy(true);
                  try {
                    const result = await gui.RegenerateExpiredCRLs();
                    toast.success(
                      `Regenerated ${result.succeeded} CRL(s), ${result.failed} failed`,
                    );
                    await load();
                  } catch (err) {
                    toast.error(errorMessage(err));
                  } finally {
                    setBusy(false);
                  }
                })();
              }}
            >
              <RefreshCw />
              Refresh expired
            </Button>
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
              onClick={() => setImportOpen(true)}
            >
              <Upload />
              Import CRL
            </Button>
            <Button size="sm" onClick={() => setGenerateOpen(true)}>
              <Plus />
              Generate CRL
            </Button>
          </div>
        }
      />

      {checked.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 border border-border px-2 py-1 text-xs">
          <span className="text-muted-foreground">
            {checked.length} selected
          </span>
          <Button
            size="xs"
            variant="destructive"
            disabled={busy}
            onClick={() => {
              void (async () => {
                if (
                  !(await confirm({
                    title: "Delete selected CRLs",
                    description: `Delete ${checked.length} selected CRL(s)? This cannot be undone.`,
                    confirmLabel: "Delete",
                    destructive: true,
                  }))
                )
                  return;
                setBusy(true);
                try {
                  const result = await gui.BulkDeleteCRLs(
                    request<Svc.BulkRequest>({ ids: checked }),
                  );
                  toast.success(
                    `Deleted ${result.succeeded} CRL(s), ${result.failed} failed`,
                  );
                  await load();
                } catch (err) {
                  toast.error(errorMessage(err));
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
      )}

      <ErrorBanner message={error} />

      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-8">
                  <Checkbox
                    aria-label="Select all CRLs"
                    checked={
                      items.length > 0 &&
                      items.every((item) => checked.includes(item.id))
                    }
                    onCheckedChange={(checked) =>
                      setChecked(
                        checked
                          ? items.map((item) => item.id)
                          : [],
                      )
                    }
                  />
                </TableHead>
                <TableHead>Name</TableHead>
                <TableHead>CRL Number</TableHead>
                <TableHead>Issuer</TableHead>
                <TableHead>This update</TableHead>
                <TableHead>Next update</TableHead>
                <TableHead className="text-right">Entries</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={8}
                    className="py-8 text-center text-muted-foreground"
                  >
                    {loading ? "Loading CRLs..." : "No CRLs found."}
                  </TableCell>
                </TableRow>
              ) : (
                items.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell>
                      <Checkbox
                        aria-label={`Select CRL ${item.name}`}
                        checked={checked.includes(item.id)}
                        onCheckedChange={(checked) =>
                          setChecked((current) =>
                            checked
                              ? [...current, item.id]
                              : current.filter((id) => id !== item.id),
                          )
                        }
                      />
                    </TableCell>
                    <TableCell>
                      <div className="font-medium">{item.name}</div>
                      <div className="font-mono text-[10px] text-muted-foreground">
                        {item.id}
                      </div>
                    </TableCell>
                    <TableCell>{item.crl_number}</TableCell>
                    <TableCell className="font-mono text-[10px]">
                      {item.issuer_id}
                    </TableCell>
                    <TableCell>{formatDate(item.this_update)}</TableCell>
                    <TableCell>{formatDate(item.next_update)}</TableCell>
                    <TableCell className="text-right">
                      {item.entry_count}
                    </TableCell>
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

      <GenerateCRLDialog
        open={generateOpen}
        onOpenChange={setGenerateOpen}
        onGenerated={() => {
          setOffset(0);
          void load();
        }}
      />

      <ImportCRLDialog
        open={importOpen}
        onOpenChange={setImportOpen}
        onImported={() => {
          setOffset(0);
          void load();
        }}
      />

      <CRLDetailDialog
        crlId={selectedId}
        onOpenChange={(open) => !open && setSelectedId(null)}
      />

      <ExportDialog
        open={exportId !== null}
        onOpenChange={(open) => !open && setExportId(null)}
        title="Export CRL"
        formats={["pem", "der"]}
        onExport={async (format) => {
          if (!exportId) throw new Error("No CRL selected");
          const artifact = await gui.RenderCRL(
            request<Svc.ExportRequest>({
              id: exportId,
              format,
              trust_only: false,
            }),
          );
          return artifact;
        }}
        onDownload={(artifact) => {
          if (!exportId) return;
          void gui.RecordExport(
            Svc.AuditEntityType.AuditEntityCRL,
            exportId,
            artifact.format || "pem",
          );
        }}
      />
    </div>
  );
}

function GenerateCRLDialog({
  open,
  onOpenChange,
  onGenerated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onGenerated: () => void;
}) {
  const [issuers, setIssuers] = useState<IssuerOption[]>([]);
  const [issuerId, setIssuerId] = useState("");
  const [ttl, setTtl] = useState("168h");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setIssuerId("");
    setTtl("168h");
    void (async () => {
      try {
        const page = await gui.QueryCertificates(
          request<Svc.ListCertificatesRequest>({ limit: 0 }),
        );
        setIssuers(
          (page.items ?? [])
            .filter(
              (cert) =>
                (cert.type === "CA" || cert.type === "INTERMEDIATE") &&
                !cert.is_revoked,
            )
            .map((cert) => ({
              id: cert.id,
              name: cert.common_name,
              type: cert.type,
            })),
        );
      } catch (error) {
        toast.error(errorMessage(error));
      }
    })();
  }, [open]);

  const submit = async () => {
    if (!issuerId) {
      toast.error("Select an issuer certificate");
      return;
    }
    setBusy(true);
    try {
      await gui.GenerateCRLDetail(
        request<Svc.GenerateCRLRequest>({ issuer_id: issuerId, ttl }),
      );
      toast.success("CRL generated");
      onOpenChange(false);
      onGenerated();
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
          <DialogTitle>Generate CRL</DialogTitle>
          <DialogDescription>
            Signs a new revocation list containing all revoked certificates
            issued by the selected CA.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label>Issuer CA *</Label>
            <Select
              items={issuers.map((issuer) => ({
                value: issuer.id,
                label: `${issuer.name} (${issuer.type})`,
              }))}
              value={issuerId}
              onValueChange={(value) => setIssuerId(value ?? "")}
            >
              <SelectTrigger className="w-full">
                <SelectValue placeholder="Select issuing CA" />
              </SelectTrigger>
              <SelectContent>
                {issuers.length === 0 ? (
                  <SelectItem value="__none" disabled>
                    No CA certificates available
                  </SelectItem>
                ) : (
                  issuers.map((issuer) => (
                    <SelectItem key={issuer.id} value={issuer.id}>
                      {issuer.name} ({issuer.type})
                    </SelectItem>
                  ))
                )}
              </SelectContent>
            </Select>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="crl-ttl">Validity TTL *</Label>
            <Input
              id="crl-ttl"
              value={ttl}
              onChange={(event) => setTtl(event.target.value)}
              placeholder="168h"
            />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy}>
            {busy ? "Generating..." : "Generate CRL"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ImportCRLDialog({
  open,
  onOpenChange,
  onImported,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onImported: () => void;
}) {
  const [issuers, setIssuers] = useState<IssuerOption[]>([]);
  const [issuerId, setIssuerId] = useState("");
  const [pem, setPem] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setIssuerId("");
    setPem("");
    void (async () => {
      try {
        const page = await gui.QueryCertificates(
          request<Svc.ListCertificatesRequest>({ limit: 0 }),
        );
        setIssuers(
          (page.items ?? [])
            .filter(
              (cert) =>
                (cert.type === "CA" || cert.type === "INTERMEDIATE") &&
                !cert.is_revoked,
            )
            .map((cert) => ({
              id: cert.id,
              name: cert.common_name,
              type: cert.type,
            })),
        );
      } catch (error) {
        toast.error(errorMessage(error));
      }
    })();
  }, [open]);

  const submit = async () => {
    if (!issuerId) {
      toast.error("Select an issuer certificate");
      return;
    }
    setBusy(true);
    try {
      await gui.ImportCRLDetail(
        request<Svc.ImportCRLRequest>({ crl_pem: pem, issuer_id: issuerId }),
      );
      toast.success("CRL imported");
      onOpenChange(false);
      onImported();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Import CRL</DialogTitle>
          <DialogDescription>
            Paste a PEM-encoded X.509 CRL and select the issuer whose key signed
            it. The signature is verified before import.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label>Issuer CA *</Label>
            <Select
              items={issuers.map((issuer) => ({
                value: issuer.id,
                label: `${issuer.name} (${issuer.type})`,
              }))}
              value={issuerId}
              onValueChange={(value) => setIssuerId(value ?? "")}
            >
              <SelectTrigger className="w-full">
                <SelectValue placeholder="Select issuing CA" />
              </SelectTrigger>
              <SelectContent>
                {issuers.length === 0 ? (
                  <SelectItem value="__none" disabled>
                    No CA certificates available
                  </SelectItem>
                ) : (
                  issuers.map((issuer) => (
                    <SelectItem key={issuer.id} value={issuer.id}>
                      {issuer.name} ({issuer.type})
                    </SelectItem>
                  ))
                )}
              </SelectContent>
            </Select>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="import-crl-pem">CRL PEM *</Label>
            <Textarea
              id="import-crl-pem"
              rows={10}
              value={pem}
              onChange={(event) => setPem(event.target.value)}
              placeholder="-----BEGIN X509 CRL-----"
              className="font-mono text-[11px]"
            />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy || !pem.trim() || !issuerId}>
            {busy ? "Importing..." : "Import CRL"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function CRLDetailDialog({
  crlId,
  onOpenChange,
}: {
  crlId: string | null;
  onOpenChange: (open: boolean) => void;
}) {
  const [detail, setDetail] = useState<Svc.CRLDetail | null>(null);
  const [validation, setValidation] = useState<{
    issues: string[];
    warnings: string[];
  } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!crlId) {
      setDetail(null);
      return;
    }
    setValidation(null);
    void (async () => {
      try {
        setDetail(await gui.GetCRLDetail(crlId));
      } catch (error) {
        toast.error(errorMessage(error));
      }
    })();
  }, [crlId]);

  return (
    <Dialog open={crlId !== null} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ListX className="size-4" />
            {detail?.name ?? "CRL details"}
          </DialogTitle>
          <DialogDescription>
            Signed revocation list metadata and entries.
          </DialogDescription>
        </DialogHeader>

        {!detail ? (
          <div className="text-xs text-muted-foreground">Loading...</div>
        ) : (
          <div className="grid max-h-[65vh] gap-4 overflow-y-auto pr-1">
            <div className="grid grid-cols-1 gap-x-6 gap-y-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
              <Info label="ID" value={detail.id} mono />
              <Info label="CRL number" value={String(detail.crl_number)} />
              <Info label="Issuer ID" value={detail.issuer_id} mono />
              <Info
                label="This update"
                value={formatDate(detail.this_update)}
              />
              <Info
                label="Next update"
                value={formatDate(detail.next_update)}
              />
              <Info label="Entries" value={String(detail.entry_count)} />
            </div>

            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() =>
                  void (async () => {
                    setBusy(true);
                    try {
                      const result = await gui.VerifyCRL(detail.id);
                      toast.success(
                        `CRL signature verified (number ${result?.Number ?? detail.crl_number})`,
                      );
                    } catch (error) {
                      toast.error(errorMessage(error));
                    } finally {
                      setBusy(false);
                    }
                  })()
                }
              >
                Verify signature
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() =>
                  void (async () => {
                    setBusy(true);
                    try {
                      const result = await gui.ValidateCRL(detail.id);
                      setValidation({
                        issues: result.issues ?? [],
                        warnings: result.warnings ?? [],
                      });
                      toast.success("Validation complete");
                    } catch (error) {
                      toast.error(errorMessage(error));
                    } finally {
                      setBusy(false);
                    }
                  })()
                }
              >
                Validate
              </Button>
            </div>

            {validation && (
              <div className="grid gap-1 border border-border p-3 text-xs">
                <div className="font-medium">Validation</div>
                {validation.issues.length === 0 &&
                  validation.warnings.length === 0 && (
                    <div className="text-muted-foreground">
                      No issues or warnings.
                    </div>
                  )}
                {validation.issues.map((issue, index) => (
                  <div key={`issue-${index}`} className="text-destructive">
                    Issue: {issue}
                  </div>
                ))}
                {validation.warnings.map((warning, index) => (
                  <div key={`warn-${index}`} className="text-muted-foreground">
                    Warning: {warning}
                  </div>
                ))}
              </div>
            )}

            <div className="grid gap-2">
              <div className="text-xs font-medium text-muted-foreground">
                Revoked entries
              </div>
              {(detail.entries ?? []).length === 0 ? (
                <div className="text-xs text-muted-foreground">
                  No revoked certificates.
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Certificate ID</TableHead>
                      <TableHead>Serial</TableHead>
                      <TableHead>Reason code</TableHead>
                      <TableHead>Revoked at</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(detail.entries ?? []).map((entry) => (
                      <TableRow
                        key={`${entry.certificate_id}-${entry.serial_number}`}
                      >
                        <TableCell className="font-mono text-[10px]">
                          {entry.certificate_id || "—"}
                        </TableCell>
                        <TableCell className="font-mono text-[10px]">
                          {entry.serial_number}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline">
                            {entry.revocation_reason ?? "—"}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          {formatDate(entry.revocation_time)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
