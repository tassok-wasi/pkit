import { useCallback, useEffect, useState } from "react";
import { useConfirm } from "@/components/ConfirmProvider";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Ban,
  Plus,
  RefreshCw,
  RotateCw,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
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
  REVOCATION_REASONS,
  splitList,
  statusTone,
  toDateTimeLocal,
} from "@/lib/format";

const PAGE_SIZE = 25;

type ExportTarget = { id: string; kind: "cert" | "chain" | "bundle" };

export function CertificatesPage() {
  const confirm = useConfirm();
  const [items, setItems] = useState<Svc.CertificateSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [issueOpen, setIssueOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [exportTarget, setExportTarget] = useState<ExportTarget | null>(null);
  const [checked, setChecked] = useState<string[]>([]);
  const [bulkReason, setBulkReason] = useState("unspecified");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const page = await gui.QueryCertificates(
        request<Svc.ListCertificatesRequest>({
          limit: PAGE_SIZE,
          offset,
          search: search.trim(),
          type: typeFilter === "ALL" ? "" : typeFilter,
          status: statusFilter === "ALL" ? "" : statusFilter,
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
  }, [offset, search, typeFilter, statusFilter]);

  useEffect(() => {
    const timer = setTimeout(() => void load(), 200);
    return () => clearTimeout(timer);
  }, [load]);

  return (
    <div className="grid gap-4">
      <PageTitle
        title="Certificates"
        description="Issue, inspect, validate, renew, revoke, and export X.509 certificates."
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
                      title: "Renew expiring certificates",
                      description:
                        "Renew all certificates inside the configured renewal window? Root CAs are skipped.",
                      confirmLabel: "Renew",
                    }))
                  )
                    return;
                  setBusy(true);
                  try {
                    const result = await gui.RenewExpiringCertificates(
                      request<Svc.RenewExpiringRequest>({ within_days: 0 }),
                    );
                    toast.success(
                      `Renewed ${result.succeeded}, failed ${result.failed}, skipped ${result.skipped}`,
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
              <RotateCw />
              Renew expiring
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
              Import
            </Button>
            <Button size="sm" onClick={() => setIssueOpen(true)}>
              <Plus />
              Issue certificate
            </Button>
          </div>
        }
      />

      <div className="flex flex-wrap items-center gap-2">
        <Input
          className="w-full sm:w-64"
          placeholder="Search CN, serial, SKID..."
          value={search}
          onChange={(event) => {
            setOffset(0);
            setSearch(event.target.value);
          }}
        />
        <Select
          items={[
            { value: "ALL", label: "All types" },
            { value: "CA", label: "Root CA" },
            { value: "INTERMEDIATE", label: "Intermediate CA" },
            { value: "LEAF", label: "Leaf" },
          ]}
          value={typeFilter}
          onValueChange={(value) => {
            setOffset(0);
            setTypeFilter(value ?? "ALL");
          }}
        >
          <SelectTrigger className="w-full sm:w-40">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ALL">All types</SelectItem>
            <SelectItem value="CA">Root CA</SelectItem>
            <SelectItem value="INTERMEDIATE">Intermediate CA</SelectItem>
            <SelectItem value="LEAF">Leaf</SelectItem>
          </SelectContent>
        </Select>
        <Select
          items={[
            { value: "ALL", label: "All statuses" },
            { value: "ACTIVE", label: "Active" },
            { value: "REVOKED", label: "Revoked" },
            { value: "EXPIRED", label: "Expired" },
          ]}
          value={statusFilter}
          onValueChange={(value) => {
            setOffset(0);
            setStatusFilter(value ?? "ALL");
          }}
        >
          <SelectTrigger className="w-full sm:w-40">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ALL">All statuses</SelectItem>
            <SelectItem value="ACTIVE">Active</SelectItem>
            <SelectItem value="REVOKED">Revoked</SelectItem>
            <SelectItem value="EXPIRED">Expired</SelectItem>
          </SelectContent>
        </Select>
        {checked.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 border border-border px-2 py-1 text-xs">
            <span className="text-muted-foreground">
              {checked.length} selected
            </span>
            <Select
              items={REVOCATION_REASONS}
              value={bulkReason}
              onValueChange={(value) => setBulkReason(value ?? "unspecified")}
            >
              <SelectTrigger className="h-7 w-full sm:w-48">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {REVOCATION_REASONS.map((item) => (
                  <SelectItem key={item.value} value={item.value}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button
              size="xs"
              variant="outline"
              disabled={busy}
              onClick={() => {
                void (async () => {
                  if (
                    !(await confirm({
                      title: "Renew selected certificates",
                      description: `Renew ${checked.length} selected certificate(s)? Previous certificates are revoked.`,
                      confirmLabel: "Renew",
                    }))
                  )
                    return;
                  setBusy(true);
                  try {
                    const result = await gui.BulkRenewCertificates(
                      request<Svc.BulkRequest>({ ids: checked }),
                    );
                    toast.success(
                      `Renewed ${result.succeeded}, failed ${result.failed}`,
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
              <RotateCw />
              Renew
            </Button>
            <Button
              size="xs"
              variant="outline"
              disabled={busy}
              onClick={() => {
                void (async () => {
                  if (
                    !(await confirm({
                      title: "Revoke selected certificates",
                      description: `Revoke ${checked.length} selected certificate(s)?`,
                      confirmLabel: "Revoke",
                      destructive: true,
                    }))
                  )
                    return;
                  setBusy(true);
                  try {
                    const result = await gui.BulkRevokeCertificates(
                      request<Svc.BulkRequest>({
                        ids: checked,
                        reason: bulkReason,
                      }),
                    );
                    toast.success(
                      `Revoked ${result.succeeded}, failed ${result.failed}`,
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
              <Ban />
              Revoke
            </Button>
            <Button
              size="xs"
              variant="destructive"
              disabled={busy}
              onClick={() => {
                void (async () => {
                  if (
                    !(await confirm({
                      title: "Delete selected certificates",
                      description: `Delete ${checked.length} selected certificate(s)? This cannot be undone.`,
                      confirmLabel: "Delete",
                      destructive: true,
                    }))
                  )
                    return;
                  setBusy(true);
                  try {
                    const result = await gui.BulkDeleteCertificates(
                      request<Svc.BulkRequest>({ ids: checked }),
                    );
                    toast.success(
                      `Deleted ${result.succeeded}, failed ${result.failed}`,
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
              <Trash2 />
              Delete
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
                    aria-label="Select all certificates"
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
                <TableHead>Type</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Serial</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={7}
                    className="py-8 text-center text-muted-foreground"
                  >
                    {loading
                      ? "Loading certificates..."
                      : "No certificates found."}
                  </TableCell>
                </TableRow>
              ) : (
                items.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell>
                      <Checkbox
                        aria-label={`Select certificate ${item.common_name}`}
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
                    <TableCell>{item.type}</TableCell>
                    <TableCell>
                      <Badge variant={statusTone(item.status)}>
                        {item.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-[10px]">
                      {item.serial_number}
                    </TableCell>
                    <TableCell>{formatDate(item.not_after)}</TableCell>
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
                          onClick={() =>
                            setExportTarget({ id: item.id, kind: "cert" })
                          }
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

      <IssueCertificateDialog
        open={issueOpen}
        onOpenChange={setIssueOpen}
        onIssued={() => {
          setOffset(0);
          void load();
        }}
      />

      <ImportCertificateDialog
        open={importOpen}
        onOpenChange={setImportOpen}
        onImported={() => {
          setOffset(0);
          void load();
        }}
      />

      <CertificateDetailDialog
        certId={selectedId}
        onOpenChange={(open) => !open && setSelectedId(null)}
        onChanged={() => void load()}
        onExport={(target) => {
          setSelectedId(null);
          setExportTarget(target);
        }}
      />

      <ExportDialog
        open={exportTarget !== null}
        onOpenChange={(open) => !open && setExportTarget(null)}
        title={
          exportTarget?.kind === "cert"
            ? "Export certificate"
            : exportTarget?.kind === "chain"
              ? "Export certificate chain"
              : "Export certificate + key bundle"
        }
        description={
          exportTarget?.kind === "bundle"
            ? "The bundle contains the decrypted private key. Handle it carefully."
            : undefined
        }
        formats={
          exportTarget?.kind === "cert"
            ? ["pem", "der"]
            : exportTarget?.kind === "chain"
              ? ["pem", "pkcs7"]
              : ["pkcs12", "pem"]
        }
        defaultFormat={exportTarget?.kind === "bundle" ? "pkcs12" : "pem"}
        showTrustOnly={exportTarget?.kind === "chain"}
        showPassphrase={exportTarget?.kind === "bundle"}
        onExport={async (format, options) => {
          if (!exportTarget) throw new Error("No certificate selected");
          if (exportTarget.kind === "cert") {
            const artifact = await gui.RenderCertificate(
              request<Svc.ExportRequest>({
                id: exportTarget.id,
                format,
                trust_only: false,
              }),
            );
            return artifact;
          }
          if (exportTarget.kind === "chain") {
            const artifact = await gui.RenderCertificateChain(
              request<Svc.ExportRequest>({
                id: exportTarget.id,
                format,
                trust_only: options.trustOnly,
              }),
            );
            return artifact;
          }
          const artifact = await gui.RenderCertificateBundle(
            request<Svc.ExportBundleRequest>({
              id: exportTarget.id,
              format,
              pass_phrase: options.passphrase,
            }),
          );
          return artifact;
        }}
        entityType={Svc.AuditEntityType.AuditEntityCertificate}
        entityId={exportTarget?.id}
      />
    </div>
  );
}

type IssuerOption = { id: string; name: string; type: string };

function IssueCertificateDialog({
  open,
  onOpenChange,
  onIssued,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onIssued: () => void;
}) {
  const [type, setType] = useState("LEAF");
  const [subject, setSubject] = useState<SubjectForm>({ ...emptySubjectForm });
  const [notBefore, setNotBefore] = useState("");
  const [notAfter, setNotAfter] = useState("");
  const [keyType, setKeyType] = useState("ecdsa-256");
  const [issuerId, setIssuerId] = useState("");
  const [templateId, setTemplateId] = useState("NONE");
  const [pathLen, setPathLen] = useState("");
  const [crlDistributionPoints, setCrlDistributionPoints] = useState("");
  const [ocspURLs, setOcspURLs] = useState("");
  const [caIssuerURLs, setCaIssuerURLs] = useState("");
  const [keyUsages, setKeyUsages] = useState<string[]>([]);
  const [extKeyUsages, setExtKeyUsages] = useState<string[]>([]);
  const [issuers, setIssuers] = useState<IssuerOption[]>([]);
  const [templates, setTemplates] = useState<Svc.CertificateTemplateDetail[]>(
    [],
  );
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setType("LEAF");
    setSubject({ ...emptySubjectForm });
    {
      const now = new Date();
      setNotBefore(toDateTimeLocal(now));
      setNotAfter(
        toDateTimeLocal(new Date(now.getTime() + 8760 * 3600 * 1000)),
      );
    }
    setKeyType("ecdsa-256");
    setIssuerId("");
    setTemplateId("NONE");
    setPathLen("");
    setCrlDistributionPoints("");
    setOcspURLs("");
    setCaIssuerURLs("");
    setKeyUsages([]);
    setExtKeyUsages([]);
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
  }, [open]);

  const applyTemplate = (value: string) => {
    setTemplateId(value);
    const tpl =
      value === "NONE" ? null : templates.find((item) => item.id === value);
    if (!tpl) {
      setType("LEAF");
      setKeyType("ecdsa-256");
      {
        const now = new Date();
        setNotBefore(toDateTimeLocal(now));
        setNotAfter(
          toDateTimeLocal(new Date(now.getTime() + 8760 * 3600 * 1000)),
        );
      }
      setPathLen("");
      setCrlDistributionPoints("");
      setOcspURLs("");
      setCaIssuerURLs("");
      setKeyUsages([]);
      setExtKeyUsages([]);
      setSubject({ ...emptySubjectForm });
      return;
    }
    setType(tpl.cert_type || "LEAF");
    setKeyType(tpl.key_algorithm || "ecdsa-256");
    {
      const now = new Date();
      setNotBefore(toDateTimeLocal(now));
      setNotAfter(
        toDateTimeLocal(
          new Date(now.getTime() + tpl.validity_hours * 3600 * 1000),
        ),
      );
    }
    setPathLen(tpl.path_length == null ? "" : String(tpl.path_length));
    setCrlDistributionPoints(tpl.crl_distribution_points ?? "");
    setOcspURLs(tpl.ocsp_urls ?? "");
    setCaIssuerURLs(tpl.ca_issuer_urls ?? "");
    setKeyUsages(splitList(tpl.key_usage ?? ""));
    setExtKeyUsages(splitList(tpl.extended_key_usage ?? ""));
    const sans = tpl.sans ?? [];
    const byKind = (kind: string) =>
      sans
        .filter((san) => san.kind === kind)
        .map((san) => san.value)
        .join(", ");
    setSubject({
      commonName: tpl.common_name ?? "",
      organization: tpl.organization ?? "",
      organizationalUnit: tpl.organizational_unit ?? "",
      locality: tpl.locality ?? "",
      province: tpl.province ?? "",
      country: tpl.country ?? "",
      dnsNames: byKind("DNS"),
      emails: byKind("EMAIL"),
      ips: byKind("IP"),
      uris: byKind("URI"),
    });
  };

  const selectedTemplate =
    templateId === "NONE"
      ? null
      : (templates.find((item) => item.id === templateId) ?? null);

  const submit = async () => {
    if (!subject.commonName.trim()) {
      toast.error("Common name is required");
      return;
    }
    if (type !== "CA" && !issuerId) {
      toast.error("Select an issuer certificate");
      return;
    }
    setBusy(true);
    try {
      const pathLenValue = pathLen.trim() === "" ? null : Number(pathLen);
      const req = request<Svc.IssueRequest>({
        type: type as any,
        subject: buildSubject(subject) as any,
        sans: buildSANs(subject) as any,
        not_before: notBefore ? new Date(notBefore).toISOString() : "",
        not_after: notAfter ? new Date(notAfter).toISOString() : "",
        key_id: "",
        key_type: keyType,
        issuer_id: type === "CA" ? "" : issuerId,
        key_usages: keyUsages,
        ext_key_usages: extKeyUsages,
        path_len: Number.isNaN(pathLenValue) ? null : pathLenValue,
        template_id: templateId === "NONE" ? "" : templateId,
        crl_distribution_points: splitList(crlDistributionPoints),
        ocsp_urls: splitList(ocspURLs),
        ca_issuer_urls: splitList(caIssuerURLs),
      });
      await gui.IssueCertificateDetail(req);
      toast.success("Certificate issued");
      onOpenChange(false);
      onIssued();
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
          <DialogTitle>Issue certificate</DialogTitle>
          <DialogDescription>
            Issue a root CA, intermediate CA, or leaf certificate. A new key is
            generated automatically.
          </DialogDescription>
        </DialogHeader>
        <div className="grid max-h-[65vh] gap-3 overflow-y-auto pr-1">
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
              onValueChange={(value) => applyTemplate(value ?? "NONE")}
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
              <p className="text-[10px] text-muted-foreground">
                {selectedTemplate.description
                  ? `${selectedTemplate.description} — `
                  : ""}
                Template defaults were filled in below (subject, SANs,
                certificate type, key type, TTL, path length, usages). You can
                override any field; the template is still referenced on the
                certificate.
              </p>
            )}
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label>Certificate type</Label>
              <Select
                items={[
                  { value: "CA", label: "Root CA" },
                  { value: "INTERMEDIATE", label: "Intermediate CA" },
                  { value: "LEAF", label: "Leaf" },
                ]}
                value={type}
                onValueChange={(value) => setType(value ?? "LEAF")}
              >
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="CA">Root CA</SelectItem>
                  <SelectItem value="INTERMEDIATE">Intermediate CA</SelectItem>
                  <SelectItem value="LEAF">Leaf</SelectItem>
                </SelectContent>
              </Select>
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

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="cert-not-before">Not before</Label>
              <Input
                id="cert-not-before"
                type="datetime-local"
                value={notBefore}
                onChange={(event) => setNotBefore(event.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="cert-not-after">Not after</Label>
              <Input
                id="cert-not-after"
                type="datetime-local"
                value={notAfter}
                onChange={(event) => setNotAfter(event.target.value)}
              />
            </div>
          </div>
          <p className="text-[10px] text-muted-foreground">
            Certificates are valid between Not before and Not after.
          </p>

          {type !== "CA" && (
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
          )}

          <SubjectFields value={subject} onChange={setSubject} />

          <div className="grid gap-3">
            <UsageSelector
              label="Key usage"
              kind="key"
              options={KEY_USAGE_OPTIONS}
              value={keyUsages}
              onChange={setKeyUsages}
              hint="Leave empty to let the backend/template choose defaults (CA: certificate signing + CRL signing; leaf: digital signature, plus key encipherment for RSA)."
            />
            <UsageSelector
              label="Extended key usage"
              kind="extended"
              options={EXT_KEY_USAGE_OPTIONS}
              value={extKeyUsages}
              onChange={setExtKeyUsages}
              hint="Leave empty to let the backend/template choose defaults (server auth + client auth for leaf certificates)."
            />
          </div>

          <div className="grid gap-1.5">
            <Label htmlFor="cert-pathlen">
              Path length{" "}
              {type === "LEAF"
                ? "(not applicable)"
                : "(empty = unconstrained, 0 = leaf-only)"}
            </Label>
            <Input
              id="cert-pathlen"
              type="number"
              min={0}
              value={pathLen}
              onChange={(event) => setPathLen(event.target.value)}
              disabled={type === "LEAF"}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="grid gap-1.5">
              <Label htmlFor="cert-cdp">CRL distribution points</Label>
              <Input
                id="cert-cdp"
                value={crlDistributionPoints}
                onChange={(event) =>
                  setCrlDistributionPoints(event.target.value)
                }
                placeholder="https://pki.example/ca.crl"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="cert-ocsp">OCSP URLs</Label>
              <Input
                id="cert-ocsp"
                value={ocspURLs}
                onChange={(event) => setOcspURLs(event.target.value)}
                placeholder="https://ocsp.example"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="cert-ca-issuer">CA issuer URLs</Label>
              <Input
                id="cert-ca-issuer"
                value={caIssuerURLs}
                onChange={(event) => setCaIssuerURLs(event.target.value)}
                placeholder="https://pki.example/ca.crt"
              />
            </div>
          </div>
          <p className="text-[10px] text-muted-foreground">
            Comma-separated absolute http(s) URLs. Leave empty to use template
            defaults.
          </p>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy}>
            {busy ? "Issuing..." : "Issue certificate"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ImportCertificateDialog({
  open,
  onOpenChange,
  onImported,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onImported: () => void;
}) {
  const [pem, setPem] = useState("");
  const [keyId, setKeyId] = useState("");
  const [issuerId, setIssuerId] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) {
      setPem("");
      setKeyId("");
      setIssuerId("");
    }
  }, [open]);

  const submit = async () => {
    setBusy(true);
    try {
      await gui.ImportCertificateDetail(
        request<Svc.ImportCertificateRequest>({
          certificate_pem: pem,
          key_id: keyId.trim(),
          issuer_id: issuerId.trim(),
        }),
      );
      toast.success("Certificate imported");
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
          <DialogTitle>Import certificate</DialogTitle>
          <DialogDescription>
            Paste a PEM-encoded X.509 certificate. Optionally link it to an
            existing key pair and issuer certificate.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="import-cert-key">Key ID (optional)</Label>
              <Input
                id="import-cert-key"
                value={keyId}
                onChange={(event) => setKeyId(event.target.value)}
                placeholder="Existing key pair ID"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="import-cert-issuer">Issuer ID (optional)</Label>
              <Input
                id="import-cert-issuer"
                value={issuerId}
                onChange={(event) => setIssuerId(event.target.value)}
                placeholder="Auto-detected when omitted"
              />
            </div>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="import-cert-pem">Certificate PEM *</Label>
            <Textarea
              id="import-cert-pem"
              rows={10}
              value={pem}
              onChange={(event) => setPem(event.target.value)}
              placeholder="-----BEGIN CERTIFICATE-----"
              className="font-mono text-[11px]"
            />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy || !pem.trim()}>
            {busy ? "Importing..." : "Import certificate"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function CertificateDetailDialog({
  certId,
  onOpenChange,
  onChanged,
  onExport,
}: {
  certId: string | null;
  onOpenChange: (open: boolean) => void;
  onChanged: () => void;
  onExport: (target: ExportTarget) => void;
}) {
  const confirm = useConfirm();
  const [detail, setDetail] = useState<Svc.CertificateDetail | null>(null);
  const [validation, setValidation] = useState<{
    issues: string[];
    warnings: string[];
  } | null>(null);
  const [reason, setReason] = useState("unspecified");
  const [keepKey, setKeepKey] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!certId) return;
    try {
      const data = await gui.GetCertificateDetail(certId);
      setDetail(data);
      setValidation(null);
    } catch (error) {
      toast.error(errorMessage(error));
    }
  }, [certId]);

  useEffect(() => {
    if (certId) void load();
    else setDetail(null);
  }, [certId, load]);

  return (
    <Dialog open={certId !== null} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldCheck className="size-4" />
            {detail?.common_name ?? "Certificate details"}
          </DialogTitle>
          <DialogDescription>
            {detail
              ? `${detail.type} certificate · ${detail.status}`
              : "Loading..."}
          </DialogDescription>
        </DialogHeader>

        {!detail ? (
          <div className="text-sm text-muted-foreground">Loading...</div>
        ) : (
          <div className="grid max-h-[65vh] gap-4 overflow-y-auto pr-1">
            <div className="grid grid-cols-1 gap-x-6 gap-y-3 text-sm sm:grid-cols-2 lg:grid-cols-3">
              <Info label="ID" value={detail.id} mono />
              <Info label="Serial" value={detail.serial_number} mono />
              <Info label="Status" value={detail.status} />
              <Info label="Type" value={detail.type} />
              <Info label="Key algorithm" value={detail.key_algorithm || "—"} />
              <Info
                label="Signature alg"
                value={detail.signature_algorithm || "—"}
              />
              <Info label="Not before" value={formatDate(detail.not_before)} />
              <Info label="Not after" value={formatDate(detail.not_after)} />
              <Info label="Key ID" value={detail.key_id || "Keyless"} mono />
              <Info
                label="Issuer ID"
                value={detail.issuer_id || "Self-signed"}
                mono
              />
              <Info label="SKID" value={detail.skid} mono />
              <Info label="AKID" value={detail.akid} mono />
              <Info
                label="Key usage"
                value={(detail.key_usage ?? []).join(", ") || "—"}
              />
              <Info
                label="Ext key usage"
                value={(detail.extended_key_usage ?? []).join(", ") || "—"}
              />
              <Info
                label="Path length"
                value={
                  detail.path_length == null
                    ? "Unconstrained"
                    : String(detail.path_length)
                }
              />
              {detail.is_revoked && (
                <>
                  <Info
                    label="Revocation reason"
                    value={String(detail.revocation_reason ?? "—")}
                  />
                  <Info
                    label="Revocation time"
                    value={formatDate(detail.revocation_time)}
                  />
                </>
              )}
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

            {((detail.crl_distribution_points ?? []).length > 0 ||
              (detail.ocsp_urls ?? []).length > 0 ||
              (detail.ca_issuer_urls ?? []).length > 0) && (
              <div className="grid gap-1 text-sm">
                <div className="text-sm uppercase tracking-wide text-muted-foreground">
                  Revocation and issuer endpoints
                </div>
                <div className="grid gap-1">
                  {(detail.crl_distribution_points ?? []).length > 0 && (
                    <div className="break-all">
                      <span className="text-muted-foreground">CRL DP: </span>
                      {(detail.crl_distribution_points ?? []).join(", ")}
                    </div>
                  )}
                  {(detail.ocsp_urls ?? []).length > 0 && (
                    <div className="break-all">
                      <span className="text-muted-foreground">OCSP: </span>
                      {(detail.ocsp_urls ?? []).join(", ")}
                    </div>
                  )}
                  {(detail.ca_issuer_urls ?? []).length > 0 && (
                    <div className="break-all">
                      <span className="text-muted-foreground">CA issuer: </span>
                      {(detail.ca_issuer_urls ?? []).join(", ")}
                    </div>
                  )}
                </div>
              </div>
            )}

            <div className="grid gap-1 text-sm">
              <div className="text-sm uppercase tracking-wide text-muted-foreground">
                Subject Alternative Names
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
                      const chain = await gui.VerifyCertificateChain(detail.id);
                      toast.success(
                        `Chain verified (${chain?.length ?? 0} certificate${(chain?.length ?? 0) === 1 ? "" : "s"})`,
                      );
                    } catch (error) {
                      toast.error(errorMessage(error));
                    } finally {
                      setBusy(false);
                    }
                  })()
                }
              >
                Verify chain
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() =>
                  void (async () => {
                    setBusy(true);
                    try {
                      const result = await gui.ValidateCertificate(detail.id);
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
              <Button
                size="sm"
                variant="outline"
                onClick={() => onExport({ id: detail.id, kind: "cert" })}
              >
                Export cert
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={!detail.issuer_id}
                title={
                  detail.issuer_id
                    ? "Export certificate chain"
                    : "Root/self-signed certificates have no parent chain"
                }
                onClick={() => onExport({ id: detail.id, kind: "chain" })}
              >
                Export chain
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={detail.is_keyless || busy}
                onClick={() => onExport({ id: detail.id, kind: "bundle" })}
              >
                Export bundle
              </Button>
            </div>

            <div className="grid gap-3 border border-border p-3">
              <div className="grid gap-1.5">
                <Label>Renew certificate</Label>
                <div className="flex flex-wrap items-center gap-2">
                  <label className="flex items-center gap-2 text-sm">
                    <Checkbox
                      checked={keepKey}
                      onCheckedChange={(checked) => setKeepKey(checked)}
                    />
                    Reuse existing key
                  </label>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy || detail.is_revoked}
                    onClick={() =>
                      void (async () => {
                        setBusy(true);
                        try {
                          const renewed = await gui.RenewCertificate(
                            request<Svc.RenewCertificateRequest>({
                              id: detail.id,
                              issuer_id: "",
                              key_id: "",
                              key_type: "",
                              keep_key: keepKey,
                            }),
                          );
                          toast.success(`Renewed as ${renewed.id}`);
                          onChanged();
                          await load();
                        } catch (error) {
                          toast.error(errorMessage(error));
                        } finally {
                          setBusy(false);
                        }
                      })()
                    }
                  >
                    Renew
                  </Button>
                </div>
              </div>

              {!detail.is_revoked && (
                <div className="grid gap-1.5">
                  <Label>Revoke certificate</Label>
                  <div className="flex flex-wrap gap-2">
                    <Select
                      items={REVOCATION_REASONS}
                      value={reason}
                      onValueChange={(value) =>
                        setReason(value ?? "unspecified")
                      }
                    >
                      <SelectTrigger className="w-full sm:w-64">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {REVOCATION_REASONS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Button
                      size="sm"
                      variant="destructive"
                      disabled={busy}
                      onClick={() =>
                        void (async () => {
                          if (
                            !(await confirm({
                              title: "Revoke certificate",
                              description: `Revoke "${detail.common_name}"?`,
                              confirmLabel: "Revoke",
                              destructive: true,
                            }))
                          )
                            return;
                          setBusy(true);
                          try {
                            await gui.RevokeCertificate(detail.id, reason);
                            toast.success("Certificate revoked");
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
                      Revoke
                    </Button>
                  </div>
                </div>
              )}

              <div>
                <Button
                  size="sm"
                  variant="destructive"
                  disabled={busy}
                  onClick={() => {
                    void (async () => {
                      if (
                        !(await confirm({
                          title: "Delete certificate",
                          description: `Delete certificate "${detail.common_name}"? This cannot be undone.`,
                          confirmLabel: "Delete",
                          destructive: true,
                        }))
                      )
                        return;
                      setBusy(true);
                      try {
                        await gui.DeleteCertificate(detail.id);
                        toast.success("Certificate deleted");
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
                  Delete certificate
                </Button>
              </div>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
