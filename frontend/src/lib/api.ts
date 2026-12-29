import * as Svc from "../../bindings/github.com/tassok-wasi/pkit/internal/service/index";
import { GUIService as gui } from "../../bindings/github.com/tassok-wasi/pkit/internal/service/index";

export { Svc, gui };

export type ArtifactLike = {
  filename: string;
  content: string | null;
  mime_type?: string;
  format?: string;
};

export function request<T>(value: Partial<T>): T {
  return value as T;
}

export function errorMessage(error: unknown): string {
  if (error == null) return "Unknown error";
  if (typeof error === "string") return error;
  if (error instanceof Error) return error.message;
  if (typeof error === "object") {
    const maybe = error as { message?: unknown; error?: unknown; toString?: () => string };
    if (typeof maybe.message === "string" && maybe.message) return maybe.message;
    if (typeof maybe.error === "string" && maybe.error) return maybe.error;
    if (typeof maybe.toString === "function") {
      const text = maybe.toString();
      if (text && text !== "[object Object]") return text;
    }
  }
  return String(error);
}

export function base64ToBytes(input: string | null | undefined): Uint8Array {
  if (!input) return new Uint8Array();
  try {
    const binary = atob(input);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return new TextEncoder().encode(input);
  }
}

export function artifactText(artifact: ArtifactLike): string {
  return new TextDecoder().decode(base64ToBytes(artifact.content));
}

export async function copyArtifact(artifact: ArtifactLike): Promise<void> {
  await navigator.clipboard.writeText(artifactText(artifact));
}

export function downloadArtifact(artifact: ArtifactLike): void {
  const bytes = base64ToBytes(artifact.content);
  const buffer = new ArrayBuffer(bytes.length);
  new Uint8Array(buffer).set(bytes);
  const blob = new Blob([buffer], { type: artifact.mime_type || "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = artifact.filename || "export.bin";
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
