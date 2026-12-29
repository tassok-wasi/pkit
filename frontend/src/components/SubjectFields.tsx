import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import type { SubjectForm } from "@/lib/forms";

type Props = {
  value: SubjectForm;
  onChange: (next: SubjectForm) => void;
  showSans?: boolean;
  commonNameRequired?: boolean;
};

export function SubjectFields({
  value,
  onChange,
  showSans = true,
  commonNameRequired = true,
}: Props) {
  const set = (field: keyof SubjectForm, next: string) =>
    onChange({ ...value, [field]: next });

  return (
    <div className="grid gap-3">
      <div className="grid gap-1.5">
        <Label htmlFor="subject-cn">
          Common Name (CN){commonNameRequired ? " *" : ""}
        </Label>
        <Input
          id="subject-cn"
          value={value.commonName}
          onChange={(event) => set("commonName", event.target.value)}
          placeholder="e.g. api.internal.example"
        />
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="grid gap-1.5">
          <Label htmlFor="subject-org">Organization</Label>
          <Input
            id="subject-org"
            value={value.organization}
            onChange={(event) => set("organization", event.target.value)}
            placeholder="Acme Corp"
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="subject-ou">Organizational Unit</Label>
          <Input
            id="subject-ou"
            value={value.organizationalUnit}
            onChange={(event) => set("organizationalUnit", event.target.value)}
            placeholder="Platform"
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="subject-locality">Locality</Label>
          <Input
            id="subject-locality"
            value={value.locality}
            onChange={(event) => set("locality", event.target.value)}
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="subject-province">Province</Label>
          <Input
            id="subject-province"
            value={value.province}
            onChange={(event) => set("province", event.target.value)}
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="subject-country">Country (2-letter)</Label>
          <Input
            id="subject-country"
            value={value.country}
            onChange={(event) => set("country", event.target.value)}
            placeholder="ID"
            maxLength={2}
          />
        </div>
      </div>

      {showSans && (
        <div className="grid gap-3 border border-border p-3">
          <div className="text-xs font-medium text-muted-foreground">
            Subject Alternative Names
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="san-dns">
                DNS names (comma/newline separated)
              </Label>
              <Textarea
                id="san-dns"
                rows={2}
                value={value.dnsNames}
                onChange={(event) => set("dnsNames", event.target.value)}
                placeholder="api.example.com, *.example.com"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="san-emails">Email addresses</Label>
              <Textarea
                id="san-emails"
                rows={2}
                value={value.emails}
                onChange={(event) => set("emails", event.target.value)}
                placeholder="admin@example.com"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="san-ips">IP addresses</Label>
              <Textarea
                id="san-ips"
                rows={2}
                value={value.ips}
                onChange={(event) => set("ips", event.target.value)}
                placeholder="10.0.0.1, 127.0.0.1"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="san-uris">URIs</Label>
              <Textarea
                id="san-uris"
                rows={2}
                value={value.uris}
                onChange={(event) => set("uris", event.target.value)}
                placeholder="spiffe://example.com/service"
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
