export function formatDate(value?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  if (date.getFullYear() <= 1) return "—";
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function toDateTimeLocal(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export function formatDateOnly(value?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  if (date.getFullYear() <= 1) return "—";
  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
  });
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, index);
  return `${value.toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

export function splitList(value: string): string[] {
  return value
    .split(/[\n,]/)
    .map((part) => part.trim())
    .filter(Boolean);
}

export function statusTone(status: string): "default" | "secondary" | "destructive" | "outline" {
  switch (status.toUpperCase()) {
    case "ACTIVE":
    case "VALID":
    case "SIGNED":
    case "ISSUED":
      return "default";
    case "REVOKED":
    case "EXPIRED":
    case "COMPROMISED":
    case "DESTROYED":
    case "REJECTED":
      return "destructive";
    case "PENDING":
      return "secondary";
    case "ARCHIVED":
      return "outline";
    default:
      return "secondary";
  }
}

export function daysUntil(value: string): number {
  const target = new Date(value).getTime();
  if (Number.isNaN(target)) return 0;
  return Math.floor((target - Date.now()) / (1000 * 60 * 60 * 24));
}

export const KEY_TYPES = [
  { value: "ecdsa-256", label: "ECDSA P-256" },
  { value: "ecdsa-384", label: "ECDSA P-384" },
  { value: "ecdsa-521", label: "ECDSA P-521" },
  { value: "ed25519", label: "Ed25519" },
  { value: "rsa-2048", label: "RSA 2048" },
  { value: "rsa-4096", label: "RSA 4096" },
];

export const REVOCATION_REASONS = [
  { value: "unspecified", label: "Unspecified" },
  { value: "key-compromise", label: "Key compromise" },
  { value: "ca-compromise", label: "CA compromise" },
  { value: "affiliation-changed", label: "Affiliation changed" },
  { value: "superseded", label: "Superseded" },
  { value: "cessation-of-operation", label: "Cessation of operation" },
  { value: "certificate-hold", label: "Certificate hold" },
  { value: "privilege-withdrawn", label: "Privilege withdrawn" },
  { value: "a-a-compromise", label: "AA compromise" },
];

export const CREDENTIAL_KEY_TYPES = KEY_TYPES;

export const KEY_USAGE_OPTIONS = [
  { value: "digital-signature", label: "Digital signature", description: "Used for digital signatures (e.g. TLS auth, code signing)." },
  { value: "content-commitment", label: "Content commitment", description: "Non-repudiation; also known as contentCommitment." },
  { value: "key-encipherment", label: "Key encipherment", description: "Encrypting symmetric keys (common for RSA TLS certificates)." },
  { value: "data-encipherment", label: "Data encipherment", description: "Encrypting application data directly." },
  { value: "key-agreement", label: "Key agreement", description: "Key exchange / agreement (e.g. ECDH)." },
  { value: "cert-sign", label: "Certificate signing", description: "Signing certificates; required for CA certificates." },
  { value: "crl-sign", label: "CRL signing", description: "Signing certificate revocation lists; required for CA certificates." },
  { value: "encipher-only", label: "Encipher only", description: "Restricts key-agreement usage to encipherment only." },
  { value: "decipher-only", label: "Decipher only", description: "Restricts key-agreement usage to decipherment only." },
];

export const EXT_KEY_USAGE_OPTIONS = [
  { value: "server-auth", label: "Server auth", description: "TLS server authentication." },
  { value: "client-auth", label: "Client auth", description: "TLS client authentication." },
  { value: "code-signing", label: "Code signing", description: "Signing executable code or scripts." },
  { value: "email-protection", label: "Email protection", description: "S/MIME email signing and encryption." },
  { value: "time-stamping", label: "Time stamping", description: "Trusted timestamping." },
  { value: "ocsp-signing", label: "OCSP signing", description: "Signing OCSP responses." },
  { value: "any", label: "Any", description: "Allows any extended key usage; cannot be combined with other values." },
];

export const KEY_USAGES = KEY_USAGE_OPTIONS.map((option) => option.value);
export const EXT_KEY_USAGES = EXT_KEY_USAGE_OPTIONS.map((option) => option.value);
