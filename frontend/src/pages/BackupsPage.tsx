import { useCallback, useEffect, useState } from "react";
import { useConfirm } from "@/components/ConfirmProvider";
import {
  DatabaseBackup,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Plus,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ErrorBanner, Info, PageTitle } from "@/components/Page";
import { errorMessage, Svc, gui } from "@/lib/api";
import { formatBytes, formatDate } from "@/lib/format";

type BackupInfo = NonNullable<
  Awaited<ReturnType<typeof gui.ListBackups>>
>[number];

export function BackupsPage({ onLock }: { onLock: () => void }) {
  const confirm = useConfirm();
  const [info, setInfo] = useState<Svc.KeystoreInfo | null>(null);
  const [backups, setBackups] = useState<BackupInfo[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [keystore, list] = await Promise.all([
        gui.KeystoreInfo(),
        gui.ListBackups(),
      ]);
      setInfo(keystore);
      setBackups(list ?? []);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const lastBackup = backups[0];
  const totalBackupBytes = backups.reduce(
    (total, backup) => total + backup.size,
    0,
  );

  const run = async (action: () => Promise<void>, success: string) => {
    setBusy(true);
    try {
      await action();
      toast.success(success);
      await load();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid gap-4">
      <PageTitle
        title="Keystore & Backups"
        description="Create, validate, restore, and manage local SQLite database backups."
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
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  await gui.CheckIntegrity();
                }, "Integrity check passed")
              }
            >
              <ShieldCheck />
              Check integrity
            </Button>
            <Button
              size="sm"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  await gui.BackupNow("");
                }, "Backup created")
              }
            >
              <Plus />
              Backup now
            </Button>
          </div>
        }
      />

      <ErrorBanner message={error} />

      {info && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <DatabaseBackup className="size-4" />
              Keystore database
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-x-6 gap-y-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
            <Info label="Database path" value={info.db_path} mono />
            <Info label="Size" value={formatBytes(info.size_bytes)} />
            <Info label="Modified" value={formatDate(info.modified_at)} />
            <Info label="Backups" value={String(backups.length)} />
            <Info
              label="Last backup"
              value={
                lastBackup ? formatDate(lastBackup.modified_at) : "No backups yet"
              }
            />
            <Info
              label="Backup storage"
              value={
                backups.length > 0 ? formatBytes(totalBackupBytes) : "—"
              }
            />
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle>Backups ({backups.length})</CardTitle>
          {backups.length > 0 && (
            <Button
              size="sm"
              variant="destructive"
              disabled={busy}
              onClick={() => {
                void (async () => {
                  if (
                    !(await confirm({
                      title: "Delete all backups",
                      description: `Delete all ${backups.length} backup(s)?`,
                      confirmLabel: "Delete all",
                      destructive: true,
                    }))
                  )
                    return;
                  await run(
                    () => gui.DeleteAllBackups(),
                    "All backups deleted",
                  );
                })();
              }}
            >
              <Trash2 />
              Delete all
            </Button>
          )}
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Size</TableHead>
                <TableHead>Modified</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {backups.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={4}
                    className="py-8 text-center text-muted-foreground"
                  >
                    {loading ? "Loading backups..." : "No backups yet."}
                  </TableCell>
                </TableRow>
              ) : (
                backups.map((backup) => (
                  <TableRow key={backup.path}>
                    <TableCell>
                      <div className="font-medium">{backup.name}</div>
                      <div className="font-mono text-[10px] text-muted-foreground">
                        {backup.path}
                      </div>
                    </TableCell>
                    <TableCell>{formatBytes(backup.size)}</TableCell>
                    <TableCell>{formatDate(backup.modified_at)}</TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-1">
                        <Button
                          size="xs"
                          variant="outline"
                          disabled={busy}
                          onClick={() => {
                            void (async () => {
                              if (
                                !(await confirm({
                                  title: "Restore backup",
                                  description: `Restore backup "${backup.name}"? The current database is preserved as a safety backup and you will be locked out until you unlock again.`,
                                  confirmLabel: "Restore",
                                }))
                              )
                                return;
                              setBusy(true);
                              try {
                                const result = await gui.RestoreBackup(
                                  backup.path,
                                );
                                toast.success(
                                  `Restored from ${result.restored_from}. Safety backup: ${result.safety_backup}`,
                                );
                                onLock();
                              } catch (error) {
                                toast.error(errorMessage(error));
                              } finally {
                                setBusy(false);
                              }
                            })();
                          }}
                        >
                          Restore
                        </Button>
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={busy}
                          onClick={() => {
                            void (async () => {
                              if (
                                !(await confirm({
                                  title: "Delete backup",
                                  description: `Delete backup "${backup.name}"?`,
                                  confirmLabel: "Delete",
                                  destructive: true,
                                }))
                              )
                                return;
                              await run(
                                () => gui.DeleteBackup(backup.path),
                                "Backup deleted",
                              );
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
    </div>
  );
}
