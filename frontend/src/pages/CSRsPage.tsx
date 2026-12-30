import { useCallback, useEffect, useState } from "react";
import { useConfirm } from "@/components/ConfirmProvider";
import { Checkbox } from "@/components/ui/checkbox";
import { FileSignature, Plus, RefreshCw, Upload } from "lucide-react";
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
import { SubjectFields } from "@/components/SubjectFields";
import { UsageSelector } from "@/components/UsageSelector";
import { errorMessage, Svc, gui, request } from "@/lib/api";
import {
  buildSANs,
  buildSubject,
  emptySubjectForm,
  type SubjectForm,
} from "@/lib/forms";
import {
  EXT_KEY_USAGE_OPTIONS,
  formatDate,
  KEY_TYPES,
  KEY_USAGE_OPTIONS,
  splitList,
  statusTone,
  toDateTimeLocal,
} from "@/lib/format";

const PAGE_SIZE = 25;

export function CSRsPage() {
  const confirm = useConfirm();
  const [items, setItems] = useState<Svc.CSRSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("ALL");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [generateOpen, setGenerateOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [exportId, setExportId] = useState<string | null>(null);
  const [checked, setChecked] = useState<string[]>([]);
  const [bulkReason, setBulkReason] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const page = await gui.QueryCSRs(
        request<Svc.ListCSRsRequest>({
          limit: PAGE_SIZE,
          offset,
          search: search.trim(),
          status: status === "ALL" ? "" : status,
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
  }, [offset, search, status]);

  useEffect(() => {
    const timer = setTimeout(() => void load(), 200);
    return () => clearTimeout(timer);
  }, [load]);

  return (
    <div className="grid gap-4">
      <PageTitle
        title="Certificate Signing Requests"
        description="Generate or import CSRs, then review and sign them into certificates."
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
              onClick={() => setImportOpen(true)}
            >
              <Upload />
              Import CSR
            </Button>
            <Button size="sm" onClick={() => setGenerateOpen(true)}>
              <Plus />
              Generate CSR
            </Button>
          </div>
        }
      />

      <div className="flex flex-wrap items-center gap-2">
        <Input
          className="w-full sm:w-64"
          placeholder="Search common name..."
          value={search}
          onChange={(event) => {
            setOffset(0);
            setSearch(event.target.value);
          }}
        />
        <Select
          items={[
            { value: "ALL", label: "All statuses" },
            { value: "PENDING", label: "Pending" },
            { value: "SIGNED", label: "Signed" },
            { value: "REJECTED", label: "Rejected" },
          ]}
          value={status}
          onValueChange={(value) => {
            setOffset(0);
            setStatus(value ?? "ALL");
          }}
        >
          <SelectTrigger className="w-full sm:w-40">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ALL">All statuses</SelectItem>
            <SelectItem value="PENDING">Pending</SelectItem>
            <SelectItem value="SIGNED">Signed</SelectItem>
            <SelectItem value="REJECTED">Rejected</SelectItem>
          </SelectContent>
        </Select>
        {checked.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 border border-border px-2 py-1 text-xs">
            <span className="text-muted-foreground">
              {checked.length} selected
            </span>
            <Input
              className="h-7 w-full sm:w-56"
              placeholder="Bulk rejection reason"
              value={bulkReason}
              onChange={(event) => setBulkReason(event.target.value)}
            />
            <Button
              size="xs"
              variant="destructive"
              disabled={busy}
              onClick={() => {
                void (async () => {
                  if (
                    !(await confirm({
                      title: "Reject selected CSRs",
                      description: `Reject ${checked.length} selected pending CSR(s)?`,
                      confirmLabel: "Reject",
                      destructive: true,
                    }))
                  )
                    return;
                  setBusy(true);
                  try {
                    const result = await gui.BulkRejectCSRs(
                      request<Svc.BulkRequest>({
                        ids: checked,
                        reason: bulkReason.trim(),
                      }),
                    );
                    toast.success(
                      `Rejected ${result.succeeded}, failed ${result.failed}`,
                    );
                    await load();
                  } catch (error) {
                    toast.error(errorMessage(error));
                  } finally {
                    setBusy(false);
                  }
                })();
              }}
            >
              Reject
            </Button>
          </div>
        )}
      </div>

      <ErrorBanner message={error} />

      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-8">
                  <Checkbox
                    aria-label="Select all CSRs"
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
                <TableHead>Common Name</TableHead>
                <TableHead>Key</TableHead>
                <TableHead>Status</TableHead>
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
                    {loading ? "Loading CSRs..." : "No CSRs found."}
                  </TableCell>
                </TableRow>
              ) : (
                items.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell>
                      <Checkbox
                        aria-label={`Select CSR ${item.common_name}`}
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
                      <div className="font-medium">{item.common_name}</div>
                      <div className="font-mono text-[10px] text-muted-foreground">
                        {item.id}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div>{item.key_algorithm || "—"}</div>
                      {item.is_external && (
                        <Badge variant="outline" className="mt-0.5">
                          External
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      <Badge variant={statusTone(item.status)}>
                        {item.status}
                      </Badge>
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

      <GenerateCSRDialog
        open={generateOpen}
        onOpenChange={setGenerateOpen}
        onCreated={() => {
          setOffset(0);
          void load();
        }}
      />

      <ImportCSRDialog
        open={importOpen}
        onOpenChange={setImportOpen}
        onImported={() => {
          setOffset(0);
          void load();
        }}
      />

      <CSRDetailDialog
        csrId={selectedId}
        onOpenChange={(open) => !open && setSelectedId(null)}
        onChanged={() => void load()}
      />

      <ExportDialog
        open={exportId !== null}
        onOpenChange={(open) => !open && setExportId(null)}
        title="Export CSR"
        formats={["pem", "der"]}
        onExport={async (format) => {
          if (!exportId) throw new Error("No CSR selected");
          const artifact = await gui.RenderCSR(
            request<Svc.ExportRequest>({
              id: exportId,
              format,
              trust_only: false,
            }),
          );
          return artifact;
        }}
        entityType={Svc.AuditEntityType.AuditEntityCSR}
        entityId={exportId ?? undefined}
      />
    </div>
  );
}

function GenerateCSRDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: () => void;
}) {
  const [subject, setSubject] = useState<SubjectForm>({ ...emptySubjectForm });
  const [keyType, setKeyType] = useState("ecdsa-256");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) {
      setSubject({ ...emptySubjectForm });
      setKeyType("ecdsa-256");
    }
  }, [open]);

  const submit = async () => {
    if (!subject.commonName.trim()) {
      toast.error("Common name is required");
      return;
    }
    setBusy(true);
    try {
      const req = request<Svc.GenerateCSRRequest>({
        subject: buildSubject(subject) as any,
        sans: buildSANs(subject) as any,
        key_type: keyType,
        key_id: "",
      });
      await gui.GenerateCSRDetail(req);
      toast.success("CSR generated");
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
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>Generate CSR</DialogTitle>
          <DialogDescription>
            A new key pair is generated and stored with the CSR.
          </DialogDescription>
        </DialogHeader>
        <div className="grid max-h-[65vh] gap-3 overflow-y-auto pr-1">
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
          <SubjectFields value={subject} onChange={setSubject} />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy}>
            {busy ? "Generating..." : "Generate CSR"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ImportCSRDialog({
  open,
  onOpenChange,
  onImported,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onImported: () => void;
}) {
  const [pem, setPem] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) setPem("");
  }, [open]);

  const submit = async () => {
    setBusy(true);
    try {
      await gui.ImportCSRDetail(pem);
      toast.success("CSR imported");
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
          <DialogTitle>Import CSR</DialogTitle>
          <DialogDescription>
            Paste a PEM-encoded PKCS#10 certificate signing request.
          </DialogDescription>
        </DialogHeader>
        <Textarea
          rows={12}
          value={pem}
          onChange={(event) => setPem(event.target.value)}
          placeholder="-----BEGIN CERTIFICATE REQUEST-----"
          className="font-mono text-[11px]"
        />
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy || !pem.trim()}>
            {busy ? "Importing..." : "Import CSR"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

type IssuerOption = { id: string; name: string; type: string };

function CSRDetailDialog({
  csrId,
  onOpenChange,
  onChanged,
}: {
  csrId: string | null;
  onOpenChange: (open: boolean) => void;
  onChanged: () => void;
}) {
  const confirm = useConfirm();
  const [detail, setDetail] = useState<Svc.CSRDetail | null>(null);
  const [issuers, setIssuers] = useState<IssuerOption[]>([]);
  const [templates, setTemplates] = useState<Svc.CertificateTemplateDetail[]>(
    [],
  );
  const [verifyInfo, setVerifyInfo] = useState<{
    keyDetail: string;
    issues: string[];
  } | null>(null);
  const [validation, setValidation] = useState<{
    issues: string[];
    warnings: string[];
  } | null>(null);
  const [signType, setSignType] = useState("LEAF");
  const [signNotBefore, setSignNotBefore] = useState("");
  const [signNotAfter, setSignNotAfter] = useState("");
  const [signPathLen, setSignPathLen] = useState("");
  const [signCdp, setSignCdp] = useState("");
  const [signOcsp, setSignOcsp] = useState("");
  const [signCaIssuer, setSignCaIssuer] = useState("");
  const [issuerId, setIssuerId] = useState("");
  const [templateId, setTemplateId] = useState("NONE");
  const [signKeyUsages, setSignKeyUsages] = useState<string[]>([]);
  const [signExtKeyUsages, setSignExtKeyUsages] = useState<string[]>([]);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!csrId) return;
    try {
      const data = await gui.GetCSRDetail(csrId);
      setDetail(data);
      setVerifyInfo(null);
      setValidation(null);
      setSignType("LEAF");
      {
        const now = new Date();
        setSignNotBefore(toDateTimeLocal(now));
        setSignNotAfter(
          toDateTimeLocal(new Date(now.getTime() + 8760 * 3600 * 1000)),
        );
      }
      setSignPathLen("");
      setSignCdp("");
      setSignOcsp("");
      setSignCaIssuer("");
      setTemplateId("NONE");
      setSignKeyUsages([]);
      setSignExtKeyUsages([]);
    } catch (error) {
      toast.error(errorMessage(error));
    }
  }, [csrId]);

  useEffect(() => {
    if (csrId) {
      void load();
      void (async () => {
        try {
          const [certPage, tpls] = await Promise.all([
            gui.QueryCertificates(
              request<Svc.ListCertificatesRequest>({ limit: 0 }),
            ),
            gui.ListCertificateTemplateDetails(),
          ]);
          setIssuers(
            (certPage.items ?? [])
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
          setTemplates(tpls ?? []);
        } catch (error) {
          toast.error(errorMessage(error));
        }
      })();
    } else {
      setDetail(null);
    }
  }, [csrId, load]);

  const applySignTemplate = (value: string) => {
    setTemplateId(value);
    const tpl =
      value === "NONE" ? null : templates.find((item) => item.id === value);
    if (!tpl) {
      setSignType("LEAF");
      {
        const now = new Date();
        setSignNotBefore(toDateTimeLocal(now));
        setSignNotAfter(
          toDateTimeLocal(new Date(now.getTime() + 8760 * 3600 * 1000)),
        );
      }
      setSignPathLen("");
      setSignCdp("");
      setSignOcsp("");
      setSignCaIssuer("");
      setSignKeyUsages([]);
      setSignExtKeyUsages([]);
      return;
    }
    setSignType(tpl.cert_type === "INTERMEDIATE" ? "INTERMEDIATE" : "LEAF");
    {
      const now = new Date();
      setSignNotBefore(toDateTimeLocal(now));
      setSignNotAfter(
        toDateTimeLocal(
          new Date(now.getTime() + tpl.validity_hours * 3600 * 1000),
        ),
      );
    }
    setSignPathLen(tpl.path_length == null ? "" : String(tpl.path_length));
    setSignCdp(tpl.crl_distribution_points ?? "");
    setSignOcsp(tpl.ocsp_urls ?? "");
    setSignCaIssuer(tpl.ca_issuer_urls ?? "");
    setSignKeyUsages(splitList(tpl.key_usage ?? ""));
    setSignExtKeyUsages(splitList(tpl.extended_key_usage ?? ""));
  };

  const selectedTemplate =
    templateId === "NONE"
      ? null
      : (templates.find((item) => item.id === templateId) ?? null);

  const sign = async () => {
    if (!detail) return;
    if (!issuerId) {
      toast.error("Select an issuer certificate");
      return;
    }
    setBusy(true);
    try {
      const signPathLenValue =
        signPathLen.trim() === "" ? null : Number(signPathLen);
      const cert = await gui.SignCSRDetail(
        request<Svc.SignCSRRequest>({
          id: detail.id,
          type: signType,
          not_before: signNotBefore
            ? new Date(signNotBefore).toISOString()
            : "",
          not_after: signNotAfter ? new Date(signNotAfter).toISOString() : "",
          key_usages: signKeyUsages,
          ext_key_usages: signExtKeyUsages,
          path_len: Number.isNaN(signPathLenValue) ? null : signPathLenValue,
          issuer_id: issuerId,
          template_id: templateId === "NONE" ? "" : templateId,
          crl_distribution_points: splitList(signCdp),
          ocsp_urls: splitList(signOcsp),
          ca_issuer_urls: splitList(signCaIssuer),
        }),
      );
      toast.success(`CSR signed as certificate ${cert.id}`);
      await load();
      onChanged();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={csrId !== null} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FileSignature className="size-4" />
            {detail?.common_name ?? "CSR details"}
          </DialogTitle>
          <DialogDescription>
            {detail
              ? `${detail.status} · ${detail.is_external ? "External CSR" : `Key ${detail.key_id}`}`
              : "Loading..."}
          </DialogDescription>
        </DialogHeader>

        {!detail ? (
          <div className="text-sm text-muted-foreground">Loading...</div>
        ) : (
          <div className="grid max-h-[65vh] gap-4 overflow-y-auto pr-1">
            <div className="grid grid-cols-1 gap-x-6 gap-y-3 text-sm sm:grid-cols-2 lg:grid-cols-3">
              <Info label="ID" value={detail.id} mono />
              <Info label="Status" value={detail.status} />
              <Info label="Key algorithm" value={detail.key_algorithm || "—"} />
              <Info label="Key ID" value={detail.key_id || "External"} mono />
              <Info
                label="Certificate ID"
                value={detail.certificate_id || "—"}
                mono
              />
              <Info label="Created" value={formatDate(detail.created_at)} />
              <Info label="Reviewed" value={formatDate(detail.reviewed_at)} />
              <Info
                label="Fingerprint"
                value={detail.public_key_fingerprint || "—"}
                mono
              />
            </div>

            <div className="grid gap-1 text-sm">
              <div className="text-sm uppercase tracking-wide text-muted-foreground">
                Subject
              </div>
              <div>
                {[
                  detail.organization,
                  detail.organizational_unit,
                  detail.locality,
                  detail.province,
                  detail.country,
                ]
                  .filter(Boolean)
                  .join(" · ") || "—"}
              </div>
            </div>

            <div className="grid gap-1 text-sm">
              <div className="text-sm uppercase tracking-wide text-muted-foreground">
                SANs
              </div>
              {(detail.sans ?? []).length === 0 ? (
                <div className="text-muted-foreground">None</div>
              ) : (
                <div className="flex flex-wrap gap-1">
                  {(detail.sans ?? []).map((san, index) => (
                    <Badge key={`${san.kind}-${index}`} variant="outline">
                      {san.kind}: {san.value}
                    </Badge>
                  ))}
                </div>
              )}
            </div>

            {detail.review_reason && (
              <div className="text-sm">
                <span className="text-muted-foreground">Review reason: </span>
                {detail.review_reason}
              </div>
            )}

            {verifyInfo && (
              <div className="grid gap-1 border border-border p-3 text-sm">
                <div className="font-medium">Verification</div>
                <div>
                  {verifyInfo.keyDetail ||
                    "Signature and key consistency verified."}
                </div>
                {verifyInfo.issues.map((issue, index) => (
                  <div key={index} className="text-destructive">
                    {issue}
                  </div>
                ))}
              </div>
            )}

            {validation && (
              <div className="grid gap-1 border border-border p-3 text-sm">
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

            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() =>
                  void (async () => {
                    setBusy(true);
                    try {
                      const result = await gui.VerifyCSR(detail.id);
                      setVerifyInfo({
                        keyDetail: result.key_detail ?? "",
                        issues: result.issues ?? [],
                      });
                      toast.success("CSR verified");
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
                      const result = await gui.ValidateCSR(detail.id);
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

            {detail.status === "PENDING" && (
              <div className="grid gap-3 border border-border p-3">
                <div className="text-sm font-medium">Sign or reject</div>
                <div className="grid gap-1.5">
                  <Label>Template</Label>
                  <Select
                    items={[
                      { value: "NONE", label: "No template" },
                      ...templates.map((tpl) => ({
                        value: tpl.id,
                        label: `${tpl.name} (${tpl.cert_type})`,
                      })),
                    ]}
                    value={templateId}
                    onValueChange={(value) =>
                      applySignTemplate(value ?? "NONE")
                    }
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="NONE">No template</SelectItem>
                      {templates.map((tpl) => (
                        <SelectItem key={tpl.id} value={tpl.id}>
                          {tpl.name} ({tpl.cert_type})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {selectedTemplate && (
                    <p className="text-sm text-muted-foreground">
                      {selectedTemplate.description
                        ? `${selectedTemplate.description} — `
                        : ""}
                      Template defaults were filled in below (certificate type,
                      TTL, path length, usages). You can override any field.
                    </p>
                  )}
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="grid gap-1.5">
                    <Label>Certificate type</Label>
                    <Select
                      items={[
                        { value: "LEAF", label: "Leaf" },
                        { value: "INTERMEDIATE", label: "Intermediate CA" },
                      ]}
                      value={signType}
                      onValueChange={(value) => setSignType(value ?? "LEAF")}
                    >
                      <SelectTrigger className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="LEAF">Leaf</SelectItem>
                        <SelectItem value="INTERMEDIATE">
                          Intermediate CA
                        </SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="csr-sign-pathlen">Path length</Label>
                    <Input
                      id="csr-sign-pathlen"
                      type="number"
                      min={0}
                      value={signPathLen}
                      onChange={(event) => setSignPathLen(event.target.value)}
                      placeholder="unconstrained"
                    />
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="grid gap-1.5">
                    <Label htmlFor="csr-sign-not-before">Not before</Label>
                    <Input
                      id="csr-sign-not-before"
                      type="datetime-local"
                      value={signNotBefore}
                      onChange={(event) =>
                        setSignNotBefore(event.target.value)
                      }
                    />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="csr-sign-not-after">Not after</Label>
                    <Input
                      id="csr-sign-not-after"
                      type="datetime-local"
                      value={signNotAfter}
                      onChange={(event) => setSignNotAfter(event.target.value)}
                    />
                  </div>
                </div>
                <p className="text-sm text-muted-foreground">
                  Certificates are valid between Not before and Not after.
                </p>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div className="grid gap-1.5">
                    <Label htmlFor="csr-sign-cdp">CRL distribution points</Label>
                    <Input
                      id="csr-sign-cdp"
                      value={signCdp}
                      onChange={(event) => setSignCdp(event.target.value)}
                      placeholder="https://pki.example/ca.crl"
                    />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="csr-sign-ocsp">OCSP URLs</Label>
                    <Input
                      id="csr-sign-ocsp"
                      value={signOcsp}
                      onChange={(event) => setSignOcsp(event.target.value)}
                      placeholder="https://ocsp.example"
                    />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="csr-sign-ca-issuer">CA issuer URLs</Label>
                    <Input
                      id="csr-sign-ca-issuer"
                      value={signCaIssuer}
                      onChange={(event) => setSignCaIssuer(event.target.value)}
                      placeholder="https://pki.example/ca.crt"
                    />
                  </div>
                </div>
                <UsageSelector
                  label="Key usage"
                  kind="key"
                  options={KEY_USAGE_OPTIONS}
                  value={signKeyUsages}
                  onChange={setSignKeyUsages}
                  hint="Leave empty to use defaults (leaf: digital signature, plus key encipherment for RSA)."
                />
                <UsageSelector
                  label="Extended key usage"
                  kind="extended"
                  options={EXT_KEY_USAGE_OPTIONS}
                  value={signExtKeyUsages}
                  onChange={setSignExtKeyUsages}
                  hint="Leave empty to use defaults (server auth + client auth for leaf certificates)."
                />
                <div className="grid gap-1.5">
                  <Label>Issuer *</Label>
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
                <div className="flex flex-wrap items-center gap-2">
                  <Button size="sm" onClick={sign} disabled={busy}>
                    Sign CSR
                  </Button>
                  <Input
                    className="w-full sm:w-64"
                    placeholder="Rejection reason (optional)"
                    value={reason}
                    onChange={(event) => setReason(event.target.value)}
                  />
                  <Button
                    size="sm"
                    variant="destructive"
                    disabled={busy}
                    onClick={() =>
                      void (async () => {
                        if (
                          !(await confirm({
                            title: "Reject CSR",
                            description: `Reject CSR for "${detail.common_name}"?`,
                            confirmLabel: "Reject",
                            destructive: true,
                          }))
                        )
                          return;
                        setBusy(true);
                        try {
                          await gui.RejectCSR(detail.id, reason.trim());
                          toast.success("CSR rejected");
                          await load();
                          onChanged();
                        } catch (error) {
                          toast.error(errorMessage(error));
                        } finally {
                          setBusy(false);
                        }
                      })()
                    }
                  >
                    Reject
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
