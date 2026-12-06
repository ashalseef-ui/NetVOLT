export type ApiErrorKind =
  | "unauthorized"
  | "forbidden"
  | "validation"
  | "rate_limited"
  | "server"
  | "network";

export function classifyApiStatus(status: number): ApiErrorKind {
  if (status === 401) return "unauthorized";
  if (status === 403) return "forbidden";
  if (status === 429) return "rate_limited";
  if (status >= 400 && status < 500) return "validation";
  if (status >= 500) return "server";
  return "network";
}

export class ApiError extends Error {
  readonly status: number;
  readonly kind: ApiErrorKind;
  readonly payload: any;

  constructor(message: string, status: number, kind: ApiErrorKind, payload: any = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.kind = kind;
    this.payload = payload;
  }
}

let memoryToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setAuthToken(token: string | null) {
  memoryToken = token;
}

export function getAuthToken(): string | null {
  return memoryToken;
}

export function setOnUnauthorized(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

export async function apiFetch<T = any>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string> | undefined),
  };
  const method = (options.method || "GET").toUpperCase();
  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  if (method !== "GET" && method !== "HEAD" && !headers["X-Requested-With"]) {
    headers["X-Requested-With"] = "NetVOLT";
  }
  if (memoryToken) {
    headers.Authorization = `Bearer ${memoryToken}`;
  }

  let res: Response;
  try {
    res = await fetch(path, {
      ...options,
      headers,
      credentials: options.credentials ?? "same-origin",
    });
  } catch (err: any) {
    if (err?.name === "AbortError") throw err;
    throw new ApiError(err?.message || "Network connection failed", 0, "network");
  }

  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }

  if (!res.ok) {
    const kind = classifyApiStatus(res.status);
    if (kind === "unauthorized" && !path.startsWith("/api/auth/")) {
      unauthorizedHandler?.();
    }
    const message =
      (data && typeof data === "object" && typeof data.error === "string" && data.error) ||
      `Request failed (${res.status})`;
    throw new ApiError(message, res.status, kind, data);
  }

  return data as T;
}

export async function downloadBlobFromApi(path: string, filename: string) {
  const headers: Record<string, string> = {};
  if (memoryToken) {
    headers.Authorization = `Bearer ${memoryToken}`;
  }
  let res: Response;
  try {
    res = await fetch(path, { headers, credentials: "same-origin" });
  } catch (err: any) {
    throw new ApiError(err?.message || "Network connection failed", 0, "network");
  }
  if (!res.ok) {
    const txt = await res.text();
    const kind = classifyApiStatus(res.status);
    if (kind === "unauthorized") unauthorizedHandler?.();
    throw new ApiError(txt || `Download failed (${res.status})`, res.status, kind, txt);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadTextFile(filename: string, content: string, mime = "text/plain;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
