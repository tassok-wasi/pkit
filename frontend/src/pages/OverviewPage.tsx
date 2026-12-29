import { useEffect, useState } from "react";
import {
  Award,
  Database,
  FileSignature,
  KeyRound,
  ListX,
  Clock,
  ScrollText,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { errorMessage, Svc, gui, request } from "@/lib/api";
import { daysUntil, formatBytes, formatDate, statusTone } from "@/lib/format";
import type { PageKey } from "@/components/AppShell";

type Summary = {
  keys: number;
  certificates: number;
  pendingCsrs: number;
  crls: number;
  expiring: Svc.CertificateSummary[];
  keystore: Svc.KeystoreInfo | null;
  expiredCrls: Svc.CRLSummary[];
  recentAudit: Svc.AuditEventDetail[];
  error: string | null;
};

export function OverviewPage({
  onNavigate,
}: {
  onNavigate: (page: PageKey) => void;
}) {
  const [summary, setSummary] = useState<Summary | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const [
          keys,
          certificates,
          csrs,
          crls,
          expiring,
          keystore,
          expiredCrls,
          recentAudit,
        ] = await Promise.all([
          gui.QueryKeys(request<Svc.ListKeysRequest>({ limit: 1 })),
          gui.QueryCertificates(
            request<Svc.ListCertificatesRequest>({ limit: 1 }),
          ),
          gui.QueryCSRs(
            request<Svc.ListCSRsRequest>({ limit: 1, status: "PENDING" }),
          ),
          gui.QueryCRLs(request<Svc.ListCRLsRequest>({ limit: 1 })),
          gui.ListExpiringCertificates(30 * 24 * 60 * 60 * 1e9),
          gui.KeystoreInfo(),
          gui.ListExpiredCRLs(),
          gui.ListAuditEventDetails(8, 0),
        ]);
        if (cancelled) return;
        setSummary({
          keys: keys.total,
          certificates: certificates.total,
          pendingCsrs: csrs.total,
          crls: crls.total,
          expiring: expiring ?? [],
          keystore,
          expiredCrls: expiredCrls ?? [],
          recentAudit: recentAudit ?? [],
          error: null,
        });
      } catch (error) {
        if (!cancelled) {
          setSummary({
            keys: 0,
            certificates: 0,
            pendingCsrs: 0,
            crls: 0,
            expiring: [],
            keystore: null,
            expiredCrls: [],
            recentAudit: [],
            error: errorMessage(error),
          });
        }
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, []);

  if (!summary) {
    return (
      <div className="text-xs text-muted-foreground">Loading overview...</div>
    );
  }

  const stats = [
    {
      label: "Keys",
      value: summary.keys,
      icon: KeyRound,
      page: "keys" as PageKey,
    },
    {
      label: "Certificates",
      value: summary.certificates,
      icon: Award,
      page: "certificates" as PageKey,
    },
    {
      label: "Pending CSRs",
      value: summary.pendingCsrs,
      icon: FileSignature,
      page: "csrs" as PageKey,
    },
    {
      label: "CRLs",
      value: summary.crls,
      icon: ListX,
      page: "crls" as PageKey,
    },
  ];

  return (
    <div className="grid gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Overview</h1>
        <p className="text-xs text-muted-foreground">
          Local PKI inventory, keystore health, and upcoming expiry.
        </p>
      </div>

      {summary.error && (
        <div className="border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {summary.error}
        </div>
      )}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {stats.map((stat) => {
          const Icon = stat.icon;
          return (
            <button
              key={stat.label}
              type="button"
              onClick={() => onNavigate(stat.page)}
              className="text-left"
            >
              <Card className="transition-colors hover:bg-muted/40">
                <CardContent className="flex items-center justify-between">
                  <div>
                    <div className="text-xs text-muted-foreground">
                      {stat.label}
                    </div>
                    <div className="text-2xl font-semibold">{stat.value}</div>
                  </div>
                  <Icon className="size-6 text-muted-foreground" />
                </CardContent>
              </Card>
            </button>
          );
        })}
      </div>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <Card className="min-w-0 lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Clock className="size-4" />
              Expiring within 30 days
            </CardTitle>
          </CardHeader>
          <CardContent>
            {summary.expiring.length === 0 ? (
              <div className="text-xs text-muted-foreground">
                No certificates expiring soon.
              </div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Common Name</TableHead>
                    <TableHead>Type</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Expires</TableHead>
                    <TableHead className="text-right">Days left</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {summary.expiring.map((cert) => (
                    <TableRow key={cert.id}>
                      <TableCell className="font-medium">
                        {cert.common_name}
                      </TableCell>
                      <TableCell>{cert.type}</TableCell>
                      <TableCell>
                        <Badge variant={statusTone(cert.status)}>
                          {cert.status}
                        </Badge>
                      </TableCell>
                      <TableCell>{formatDate(cert.not_after)}</TableCell>
                      <TableCell className="text-right">
                        {daysUntil(cert.not_after)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Card className="min-w-0">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Database className="size-4" />
              Keystore
            </CardTitle>
          </CardHeader>
          <CardContent className="grid gap-2 text-xs">
            {summary.keystore ? (
              <>
                <Row label="Database" value={summary.keystore.db_path} mono />
                <Row
                  label="Keystore"
                  value={
                    summary.keystore.keystore_initialized
                      ? "Initialized"
                      : "Not initialized"
                  }
                />
                <Row
                  label="Size"
                  value={formatBytes(summary.keystore.size_bytes)}
                />
                <Row
                  label="Backups"
                  value={String(summary.keystore.backup_count)}
                />
                <Row
                  label="Modified"
                  value={formatDate(summary.keystore.modified_at)}
                />
                <Row
                  label="Expired CRLs"
                  value={String(summary.expiredCrls.length)}
                />
              </>
            ) : (
              <div className="text-muted-foreground">Unavailable</div>
            )}
          </CardContent>
        </Card>
      </div>

      <Card className="min-w-0">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ScrollText className="size-4" />
            Recent audit events
          </CardTitle>
        </CardHeader>
        <CardContent>
          {summary.recentAudit.length === 0 ? (
            <div className="text-xs text-muted-foreground">
              No audit events yet.
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Time</TableHead>
                  <TableHead>Event</TableHead>
                  <TableHead>Entity</TableHead>
                  <TableHead>Actor</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {summary.recentAudit.map((event) => (
                  <TableRow key={event.id}>
                    <TableCell>{formatDate(event.occurred_at)}</TableCell>
                    <TableCell className="font-medium">
                      {event.event_type}
                    </TableCell>
                    <TableCell>
                      {event.entity_type}
                      {event.entity_id ? ` / ${event.entity_id}` : ""}
                    </TableCell>
                    <TableCell>
                      {event.source}
                      {event.actor ? ` (${event.actor})` : ""}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function Row({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="grid grid-cols-[90px_1fr] gap-2 sm:grid-cols-[110px_1fr]">
      <span className="text-muted-foreground">{label}</span>
      <span className={mono ? "break-all font-mono" : "break-all"}>
        {value}
      </span>
    </div>
  );
}
