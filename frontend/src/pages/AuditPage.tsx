import { useCallback, useEffect, useState } from "react";
import { RefreshCw, Trash2, Search } from "lucide-react";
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Pagination } from "@/components/Pagination";
import { ErrorBanner, PageTitle } from "@/components/Page";
import { errorMessage, Svc, gui, request } from "@/lib/api";
import { formatDate } from "@/lib/format";

const PAGE_SIZE = 50;

export function AuditPage() {
  const [items, setItems] = useState<Svc.AuditEventDetail[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [eventType, setEventType] = useState("");
  const [entityType, setEntityType] = useState("");
  const [actor, setActor] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<Svc.AuditEventDetail | null>(null);
  const [pruneOpen, setPruneOpen] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const page = await gui.QueryAuditEvents(
        request<Svc.AuditEventFilter>({
          event_type: eventType.trim().toUpperCase(),
          entity_type: entityType.trim(),
          actor: actor.trim(),
          source: "",
          from: "0001-01-01T00:00:00Z",
          to: "0001-01-01T00:00:00Z",
          limit: PAGE_SIZE,
          offset,
        }),
      );
      setItems(page.items ?? []);
      setTotal(page.total ?? 0);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [offset, eventType, entityType, actor]);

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

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="w-56 pl-7"
            placeholder="Event type (e.g. KEY_GENERATED)"
            value={eventType}
            onChange={(event) => {
              setOffset(0);
              setEventType(event.target.value);
            }}
          />
        </div>
        <Input
          className="w-40"
          placeholder="Entity type"
          value={entityType}
          onChange={(event) => {
            setOffset(0);
            setEntityType(event.target.value);
          }}
        />
        <Input
          className="w-36"
          placeholder="Actor"
          value={actor}
          onChange={(event) => {
            setOffset(0);
            setActor(event.target.value);
          }}
        />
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
            <div className="grid gap-2 text-xs">
              <div className="grid grid-cols-2 gap-2">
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
              <pre className="max-h-72 overflow-auto border border-border p-3 font-mono text-[11px]">
                {selected.details_raw ||
                  JSON.stringify(selected.details ?? {}, null, 2)}
              </pre>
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
        <div className="grid grid-cols-2 gap-3">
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
