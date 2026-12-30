import { useCallback, useEffect, useState } from "react";
import {
  Copy,
  Download,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Search,
} from "lucide-react";
import { Dialogs } from "@wailsio/runtime";
import { toast } from "sonner";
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
import { Pagination } from "@/components/Pagination";
import { ErrorBanner, PageTitle } from "@/components/Page";
import {
  copyText,
  errorMessage,
  Svc,
  gui,
  request,
} from "@/lib/api";
import { formatDate } from "@/lib/format";

const PAGE_SIZE = 50;

export function AuditPage() {
  const [items, setItems] = useState<Svc.AuditEventDetail[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [eventType, setEventType] = useState("ALL");
  const [entityType, setEntityType] = useState("ALL");
  const [source, setSource] = useState("ALL");
  const [actor, setActor] = useState("");
  const [catalog, setCatalog] = useState<Svc.AuditCatalog | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<Svc.AuditEventDetail | null>(null);
  const [pruneOpen, setPruneOpen] = useState(false);
  const [chain, setChain] = useState<Svc.AuditChainResult | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void (async () => {
      try {
        setCatalog(await gui.AuditCatalog());
      } catch (err) {
        toast.error(errorMessage(err));
      }
    })();
  }, []);

  const filter = useCallback(
    (limit: number, offsetValue: number) =>
      request<Svc.AuditEventFilter>({
        event_type: eventType === "ALL" ? "" : eventType,
        entity_type: entityType === "ALL" ? "" : entityType,
        actor: actor.trim(),
        source: source === "ALL" ? "" : source,
        from: "0001-01-01T00:00:00Z",
        to: "0001-01-01T00:00:00Z",
        limit,
        offset: offsetValue,
      }),
    [eventType, entityType, source, actor],
  );

  const verifyChain = async () => {
    setBusy(true);
    try {
      const result = await gui.VerifyAuditChain();
      setChain(result);
      if (result.valid) {
        toast.success(`Audit chain valid (${result.hashed} event(s))`);
      } else {
        toast.error(`Audit chain invalid at ${result.broken_at_id}`);
      }
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const exportAudit = async (format: string) => {
    setBusy(true);
    try {
      const uppercase = format.toUpperCase();
      const path = await Dialogs.SaveFile({
        Title: `Export audit events (${uppercase})`,
        Filename: `audit-events.${format}`,
        Filters: [
          { DisplayName: `${uppercase} files`, Pattern: `*.${format}` },
        ],
        CanCreateDirectories: true,
      });
      if (!path) return;
      await gui.ExportAuditEventsToFile(filter(0, 0), format, path);
      toast.success(`Audit events exported to ${path}`);
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const page = await gui.QueryAuditEvents(filter(PAGE_SIZE, offset));
      setItems(page.items ?? []);
      setTotal(page.total ?? 0);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [offset, filter]);

  useEffect(() => {
    const timer = setTimeout(() => void load(), 200);
    return () => clearTimeout(timer);
  }, [load]);

  return (
    <div className="grid gap-4">
      <PageTitle
        title="Audit Log"
        description="Every mutation records an audit event. Filter and inspect security-sensitive activity."
        action={
          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => void verifyChain()}
              disabled={busy}
            >
              <ShieldCheck />
              Verify chain
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void exportAudit("json")}
              disabled={busy}
            >
              <Download />
              Export JSON
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void exportAudit("csv")}
              disabled={busy}
            >
              <Download />
              Export CSV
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
              variant="destructive"
              size="sm"
              onClick={() => setPruneOpen(true)}
            >
              <Trash2 />
              Prune
            </Button>
          </div>
        }
      />

      {chain && (
        <div
          className={`border px-3 py-2 text-xs ${
            chain.valid
              ? "border-border text-muted-foreground"
              : "border-destructive/40 bg-destructive/10 text-destructive"
          }`}
        >
          {chain.valid
            ? `Audit hash chain verified: ${chain.total} event(s).`
            : `Audit chain invalid at ${chain.broken_at_id || "unknown event"}: ${chain.message}`}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Select
          items={[
            { value: "ALL", label: "All event types" },
            ...(catalog?.event_types ?? []).map((item) => ({
              value: item,
              label: item,
            })),
          ]}
          value={eventType}
          onValueChange={(value) => {
            setOffset(0);
            setEventType(value ?? "ALL");
          }}
        >
          <SelectTrigger className="w-full sm:w-64">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ALL">All event types</SelectItem>
            {(catalog?.event_types ?? []).map((item) => (
              <SelectItem key={item} value={item}>
                {item}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select
          items={[
            { value: "ALL", label: "All entity types" },
            ...(catalog?.entity_types ?? []).map((item) => ({
              value: item,
              label: item,
            })),
          ]}
          value={entityType}
          onValueChange={(value) => {
            setOffset(0);
            setEntityType(value ?? "ALL");
          }}
        >
          <SelectTrigger className="w-full sm:w-52">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ALL">All entity types</SelectItem>
            {(catalog?.entity_types ?? []).map((item) => (
              <SelectItem key={item} value={item}>
                {item}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select
          items={[
            { value: "ALL", label: "All sources" },
            ...(catalog?.sources ?? []).map((item) => ({
              value: item,
              label: item,
            })),
          ]}
          value={source}
          onValueChange={(value) => {
            setOffset(0);
            setSource(value ?? "ALL");
          }}
        >
          <SelectTrigger className="w-full sm:w-36">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ALL">All sources</SelectItem>
            {(catalog?.sources ?? []).map((item) => (
              <SelectItem key={item} value={item}>
                {item}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <div className="relative w-full sm:w-auto">
          <Search className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="w-full pl-7 sm:w-40"
            placeholder="Actor"
            value={actor}
            onChange={(event) => {
              setOffset(0);
              setActor(event.target.value);
            }}
          />
        </div>
      </div>

      <ErrorBanner message={error} />

      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Time</TableHead>
                <TableHead>Event</TableHead>
                <TableHead>Entity</TableHead>
                <TableHead>Actor</TableHead>
                <TableHead>Details</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={5}
                    className="py-8 text-center text-muted-foreground"
                  >
                    {loading
                      ? "Loading audit events..."
                      : "No audit events found."}
                  </TableCell>
                </TableRow>
              ) : (
                items.map((event) => (
                  <TableRow
                    key={event.id}
                    className="cursor-pointer"
                    onClick={() => setSelected(event)}
                  >
                    <TableCell className="whitespace-nowrap">
                      {formatDate(event.occurred_at)}
                    </TableCell>
                    <TableCell className="font-medium">
                      {event.event_type}
                    </TableCell>
                    <TableCell>
                      {event.entity_type || "—"}
                      {event.entity_id ? ` / ${event.entity_id}` : ""}
                    </TableCell>
                    <TableCell>
                      {event.source}
                      {event.actor ? ` (${event.actor})` : ""}
                    </TableCell>
                    <TableCell className="max-w-64 truncate font-mono text-[10px] text-muted-foreground">
                      {event.details_raw ||
                        (event.details ? JSON.stringify(event.details) : "—")}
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

      <Dialog
        open={selected !== null}
        onOpenChange={(open) => !open && setSelected(null)}
      >
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>{selected?.event_type}</DialogTitle>
            <DialogDescription>
              {selected
                ? `${formatDate(selected.occurred_at)} · ${selected.source}`
                : ""}
            </DialogDescription>
          </DialogHeader>
          {selected && (
            <div className="grid gap-2 text-sm">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div>
                  <span className="text-muted-foreground">Event ID: </span>
                  <span className="font-mono">{selected.id}</span>
                </div>
                <div>
                  <span className="text-muted-foreground">Entity: </span>
                  {selected.entity_type} / {selected.entity_id || "—"}
                </div>
                <div>
                  <span className="text-muted-foreground">Actor: </span>
                  {selected.actor || "—"}
                </div>
                <div>
                  <span className="text-muted-foreground">Source: </span>
                  {selected.source || "—"}
                </div>
              </div>
              <div className="grid gap-1 text-sm">
                <div className="break-all">
                  <span className="text-muted-foreground">Event hash: </span>
                  <span className="font-mono">
                    {selected.event_hash || "—"}
                  </span>
                </div>
                <div className="break-all">
                  <span className="text-muted-foreground">Previous hash: </span>
                  <span className="font-mono">
                    {selected.prev_hash || "—"}
                  </span>
                </div>
              </div>
              {(() => {
                const detailsText =
                  selected.details_raw ||
                  JSON.stringify(selected.details ?? {}, null, 2);
                return (
                  <div className="grid gap-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm uppercase tracking-wide text-muted-foreground">
                        Details
                      </span>
                      <Button
                        size="xs"
                        variant="outline"
                        onClick={() =>
                          void (async () => {
                            try {
                              await copyText(detailsText);
                              toast.success("Details copied to clipboard");
                            } catch (error) {
                              toast.error(errorMessage(error));
                            }
                          })()
                        }
                      >
                        <Copy />
                        Copy
                      </Button>
                    </div>
                    <pre className="max-h-72 overflow-auto border border-border p-3 font-mono text-sm">
                      {detailsText}
                    </pre>
                  </div>
                );
              })()}
            </div>
          )}
        </DialogContent>
      </Dialog>

      <PruneAuditDialog
        open={pruneOpen}
        onOpenChange={setPruneOpen}
        onPruned={() => {
          setOffset(0);
          void load();
        }}
      />
    </div>
  );
}

function PruneAuditDialog({
  open,
  onOpenChange,
  onPruned,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onPruned: () => void;
}) {
  const [keepDays, setKeepDays] = useState("90");
  const [keepLatest, setKeepLatest] = useState("1000");
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    setBusy(true);
    try {
      const removed = await gui.PruneAuditEvents(
        request<Svc.AuditRetentionRequest>({
          keep_days: Number(keepDays) || 0,
          keep_latest: Number(keepLatest) || 0,
        }),
      );
      toast.success(`Pruned ${removed} audit event${removed === 1 ? "" : "s"}`);
      onOpenChange(false);
      onPruned();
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
          <DialogTitle>Prune audit events</DialogTitle>
          <DialogDescription>
            Permanently removes audit events older than Keep days and/or beyond
            Keep latest. A zero value disables that rule. This action cannot be
            undone.
          </DialogDescription>
        </DialogHeader>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="grid gap-1.5">
            <Label htmlFor="audit-days">Keep days</Label>
            <Input
              id="audit-days"
              type="number"
              min={0}
              value={keepDays}
              onChange={(event) => setKeepDays(event.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="audit-latest">Keep latest</Label>
            <Input
              id="audit-latest"
              type="number"
              min={0}
              value={keepLatest}
              onChange={(event) => setKeepLatest(event.target.value)}
            />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="destructive" onClick={submit} disabled={busy}>
            {busy ? "Pruning..." : "Prune events"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
