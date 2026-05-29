import type { AuthConfig, TokenResponse } from "./types";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function formatDetailItem(item: unknown): string {
  if (typeof item === "string") return item;
  if (typeof item === "number" || typeof item === "boolean") return String(item);
  if (!item || typeof item !== "object") return "Неизвестная ошибка";

  const record = item as Record<string, unknown>;
  const message = typeof record.msg === "string" ? record.msg : undefined;
  const location = Array.isArray(record.loc)
    ? record.loc.map(String).filter((part) => part !== "body").join(".")
    : undefined;

  if (message && location) return `${location}: ${message}`;
  if (message) return message;

  try {
    return JSON.stringify(record);
  } catch {
    return "Неизвестная ошибка";
  }
}

function formatApiDetail(detail: unknown, fallback: string): string {
  if (Array.isArray(detail)) return detail.map(formatDetailItem).join("; ") || fallback;
  if (typeof detail === "string") return detail;
  if (detail && typeof detail === "object") return formatDetailItem(detail);
  return fallback;
}

export async function api<T>(
  path: string,
  token: string | null,
  options: RequestInit = {},
): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set("Content-Type", "application/json");
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers,
  });

  if (!response.ok) {
    let message = response.statusText;
    try {
      const payload = (await response.json()) as { detail?: unknown };
      message = formatApiDetail(payload.detail, message);
    } catch {
      // Keep the HTTP status text.
    }
    throw new ApiError(response.status, message);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export async function apiBlob(
  path: string,
  token: string | null,
  options: RequestInit = {},
): Promise<Blob> {
  const headers = new Headers(options.headers);
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers,
  });

  if (!response.ok) {
    let message = response.statusText;
    try {
      const payload = (await response.json()) as { detail?: unknown };
      message = formatApiDetail(payload.detail, message);
    } catch {
      // Keep the HTTP status text.
    }
    throw new ApiError(response.status, message);
  }

  return response.blob();
}

export async function getAuthConfig(): Promise<AuthConfig> {
  return api<AuthConfig>("/auth/config", null);
}

export async function login(email: string, password: string): Promise<TokenResponse> {
  return api<TokenResponse>("/auth/login", null, {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
}

export async function mockOidcLogin(providerKey: string, email: string): Promise<TokenResponse> {
  return api<TokenResponse>("/auth/oidc/mock/callback", null, {
    method: "POST",
    body: JSON.stringify({
      provider_key: providerKey,
      email,
      claims: {
        email,
        sub: email,
        amr: ["mfa"],
      },
    }),
  });
}
