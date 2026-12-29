import { useCallback, useEffect, useState } from "react";
import { Plus, RefreshCw, Trash2 } from "lucide-react";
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
import { ErrorBanner, PageTitle } from "@/components/Page";
import { SubjectFields } from "@/components/SubjectFields";
import { UsageSelector } from "@/components/UsageSelector";
import { errorMessage, Svc, gui, request } from "@/lib/api";
import {
  EXT_KEY_USAGE_OPTIONS,
  formatDate,
  KEY_TYPES,
  KEY_USAGE_OPTIONS,
  splitList,
} from "@/lib/format";
import { emptySubjectForm, type SubjectForm } from "@/lib/forms";

export function TemplatesPage() {
  const [items, setItems] = useState<Svc.CertificateTemplateDetail[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [editing, setEditing] = useState<
    Svc.CertificateTemplateDetail | "new" | null
  >(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setItems((await gui.ListCertificateTemplateDetails()) ?? []);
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
        title="Certificate Templates"
        description="Reusable issuance defaults for validity, key algorithm, usages, and CA constraints."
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
            <Button size="sm" onClick={() => setEditing("new")}>
              <Plus />
              New template
            </Button>
          </div>
        }
      />

      <ErrorBanner message={error} />

      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Key algorithm</TableHead>
                <TableHead>Validity</TableHead>
                <TableHead>CA</TableHead>
                <TableHead>Updated</TableHead>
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
                    {loading ? "Loading templates..." : "No templates defined."}
                  </TableCell>
                </TableRow>
              ) : (
                items.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell>
                      <div className="font-medium">{item.name}</div>
                      {item.common_name && (
                        <div className="text-[10px] text-muted-foreground">
                          CN: {item.common_name}
                        </div>
                      )}
                      {item.description && (
                        <div className="text-[10px] text-muted-foreground">
                          {item.description}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>{item.cert_type}</TableCell>
                    <TableCell>{item.key_algorithm}</TableCell>
                    <TableCell>{item.validity_hours}h</TableCell>
                    <TableCell>
                      <Badge variant={item.is_ca ? "default" : "outline"}>
                        {item.is_ca
                          ? `CA${item.path_length == null ? "" : ` / ${item.path_length}`}`
                          : "No"}
                      </Badge>
                    </TableCell>
                    <TableCell>{formatDate(item.updated_at)}</TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-1">
                        <Button
                          size="xs"
                          variant="outline"
                          onClick={() => setEditing(item)}
                        >
                          Edit
                        </Button>
                        <Button
                          size="xs"
                          variant="ghost"
                          onClick={() => {
                            if (
                              !window.confirm(`Delete template "${item.name}"?`)
                            )
                              return;
                            void (async () => {
                              try {
                                await gui.DeleteCertificateTemplate(item.id);
                                toast.success("Template deleted");
                                await load();
                              } catch (error) {
                                toast.error(errorMessage(error));
                              }
                            })();
                          }}
                        >
                          <Trash2 />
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

      <TemplateDialog
        target={editing}
        onOpenChange={(open) => !open && setEditing(null)}
        onSaved={() => void load()}
      />
    </div>
  );
}

function TemplateDialog({
  target,
  onOpenChange,
  onSaved,
}: {
  target: Svc.CertificateTemplateDetail | "new" | null;
  onOpenChange: (open: boolean) => void;
  onSaved: () => void;
}) {
  const isNew = target === "new";
  const open = target !== null;
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [certType, setCertType] = useState("LEAF");
  const [keyAlgorithm, setKeyAlgorithm] = useState("ed25519");
  const [keyUsages, setKeyUsages] = useState<string[]>([]);
  const [extKeyUsages, setExtKeyUsages] = useState<string[]>([]);
  const [validityHours, setValidityHours] = useState("8760");
  const [pathLength, setPathLength] = useState("");
  const [subject, setSubject] = useState<SubjectForm>({ ...emptySubjectForm });
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!target) return;
    if (target === "new") {
      setName("");
      setDescription("");
      setCertType("LEAF");
      setKeyAlgorithm("ed25519");
      setKeyUsages([]);
      setExtKeyUsages([]);
      setValidityHours("8760");
      setPathLength("");
      setSubject({ ...emptySubjectForm });
    } else {
      setName(target.name);
      setDescription(target.description);
      setCertType(target.cert_type);
      setKeyAlgorithm(target.key_algorithm);
      setKeyUsages(splitList(target.key_usage ?? ""));
      setExtKeyUsages(splitList(target.extended_key_usage ?? ""));
      setValidityHours(String(target.validity_hours));
      setPathLength(
        target.path_length == null ? "" : String(target.path_length),
      );
      const sans = target.sans ?? [];
      const byKind = (kind: string) =>
        sans
          .filter((san) => san.kind === kind)
          .map((san) => san.value)
          .join(", ");
      setSubject({
        commonName: target.common_name ?? "",
        organization: target.organization ?? "",
        organizationalUnit: target.organizational_unit ?? "",
        locality: target.locality ?? "",
        province: target.province ?? "",
        country: target.country ?? "",
        dnsNames: byKind("DNS"),
        emails: byKind("EMAIL"),
        ips: byKind("IP"),
        uris: byKind("URI"),
      });
    }
  }, [target]);

  const submit = async () => {
    setBusy(true);
    try {
      const sans = [
        ...splitList(subject.dnsNames).map((value) => ({ kind: "DNS", value })),
        ...splitList(subject.emails).map((value) => ({ kind: "EMAIL", value })),
        ...splitList(subject.ips).map((value) => ({ kind: "IP", value })),
        ...splitList(subject.uris).map((value) => ({ kind: "URI", value })),
      ];
      const req = request<Svc.CertificateTemplateRequest>({
        name: name.trim(),
        description: description.trim(),
        cert_type: certType,
        key_algorithm: keyAlgorithm,
        key_usage: keyUsages.join(","),
        extended_key_usage: extKeyUsages.join(","),
        validity_hours: Number(validityHours),
        path_length: pathLength.trim() === "" ? null : Number(pathLength),
        is_ca: certType !== "LEAF",
        common_name: subject.commonName.trim(),
        organization: subject.organization.trim(),
        organizational_unit: subject.organizationalUnit.trim(),
        locality: subject.locality.trim(),
        province: subject.province.trim(),
        country: subject.country.trim(),
        sans,
      });
      if (isNew) {
        await gui.CreateCertificateTemplateDetail(req);
        toast.success("Template created");
      } else if (target) {
        await gui.UpdateCertificateTemplateDetail(target.id, req);
        toast.success("Template updated");
      }
      onOpenChange(false);
      onSaved();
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
          <DialogTitle>
            {isNew ? "New certificate template" : "Edit certificate template"}
          </DialogTitle>
          <DialogDescription>
            Define the default certificate profile: subject, SANs, usages,
            validity, and key settings.
          </DialogDescription>
        </DialogHeader>
        <div className="grid max-h-[65vh] gap-3 overflow-y-auto pr-1">
          <div className="grid grid-cols-2 gap-3">
            <div className="grid gap-1.5">
              <Label htmlFor="tpl-name">Name *</Label>
              <Input
                id="tpl-name"
                value={name}
                onChange={(event) => setName(event.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="tpl-desc">Description</Label>
              <Input
                id="tpl-desc"
                value={description}
                onChange={(event) => setDescription(event.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label>Certificate type</Label>
              <Select
                items={[
                  { value: "CA", label: "Root CA" },
                  { value: "INTERMEDIATE", label: "Intermediate CA" },
                  { value: "LEAF", label: "Leaf" },
                ]}
                value={certType}
                onValueChange={(value) => setCertType(value ?? "LEAF")}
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
              <Label>Key algorithm</Label>
              <Select
                items={KEY_TYPES}
                value={keyAlgorithm}
                onValueChange={(value) => setKeyAlgorithm(value ?? "ed25519")}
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
            <div className="grid gap-1.5">
              <Label htmlFor="tpl-hours">Validity hours *</Label>
              <Input
                id="tpl-hours"
                type="number"
                min={1}
                value={validityHours}
                onChange={(event) => setValidityHours(event.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="tpl-pathlen">
                Path length (empty = unconstrained)
              </Label>
              <Input
                id="tpl-pathlen"
                type="number"
                min={0}
                value={pathLength}
                onChange={(event) => setPathLength(event.target.value)}
              />
            </div>
          </div>
          <SubjectFields
            value={subject}
            onChange={setSubject}
            commonNameRequired={false}
          />

          <UsageSelector
            label="Key usage"
            kind="key"
            options={KEY_USAGE_OPTIONS}
            value={keyUsages}
            onChange={setKeyUsages}
            hint="Leave empty to use issuance defaults (CA: certificate signing + CRL signing; leaf: digital signature, plus key encipherment for RSA)."
          />
          <UsageSelector
            label="Extended key usage"
            kind="extended"
            options={EXT_KEY_USAGE_OPTIONS}
            value={extKeyUsages}
            onChange={setExtKeyUsages}
            hint="Leave empty to use issuance defaults (server auth + client auth for leaf certificates)."
          />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            onClick={submit}
            disabled={busy || !name.trim() || Number(validityHours) <= 0}
          >
            {busy ? "Saving..." : isNew ? "Create" : "Save changes"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
