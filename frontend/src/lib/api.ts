export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

const TOKEN_KEY = "cs-dev-token";
const MOCK_KEY = "cs-mock";

function read(key: string): string | null {
  try {
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function write(key: string, value: string | null): void {
  try {
    if (value === null) sessionStorage.removeItem(key);
    else sessionStorage.setItem(key, value);
  } catch {
    /* storage unavailable: mock/dev token simply don't persist */
  }
}

// Mock mode: open the app with ?mock (or build with VITE_MOCK=true) to run without the backend.
if (new URLSearchParams(window.location.search).has("mock")) write(MOCK_KEY, "1");
export const mockMode = import.meta.env.VITE_MOCK === "true" || read(MOCK_KEY) === "1";

export function exitMockMode(): void {
  write(MOCK_KEY, null);
  window.location.assign("/login");
}

/** Dev-only sign-in with a session JWT from `python -m app.cli session <id>` (OAuth not configured). */
export function setDevToken(token: string | null): void {
  write(TOKEN_KEY, token);
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  yaml?: string;
}

// Mock data (~27 KB of source) is only loaded in mock mode, so it stays out of the production entry chunk.
const loadMock = () => import("./mock").then((m) => m.mockRequest);

export async function api<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? "GET";
  if (mockMode) {
    try {
      const mockRequest = await loadMock();
      return await mockRequest<T>(method, path, options.yaml ?? options.body);
    } catch (error) {
      throw new ApiError((error as { status?: number }).status ?? 500, (error as Error).message);
    }
  }
  const headers: Record<string, string> = {};
  const token = read(TOKEN_KEY);
  if (token) headers.Authorization = `Bearer ${token}`;
  let body: string | undefined;
  if (options.yaml !== undefined) {
    headers["Content-Type"] = "application/yaml";
    body = options.yaml;
  } else if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }
  const response = await fetch(path, { method, headers, body, credentials: "same-origin" });
  if (!response.ok) throw new ApiError(response.status, await errorMessage(response));
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

async function errorMessage(response: Response): Promise<string> {
  try {
    const data = await response.json();
    if (typeof data.detail === "string") return data.detail;
    if (Array.isArray(data.detail)) {
      return data.detail
        .map((e: { loc?: unknown[]; msg: string }) => `${(e.loc ?? []).slice(1).join(".") || "body"}: ${e.msg}`)
        .join("; ");
    }
  } catch {
    /* not JSON */
  }
  return `${response.status} ${response.statusText}`;
}

/** Download an API file (reports) with the same auth as other calls. */
export async function download(path: string, filename: string): Promise<void> {
  let blob: Blob;
  if (mockMode) {
    const mockRequest = await loadMock();
    blob = new Blob([JSON.stringify(await mockRequest("GET", path, undefined), null, 2)], { type: "application/json" });
  } else {
    const token = read(TOKEN_KEY);
    const response = await fetch(path, {
      credentials: "same-origin",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) throw new ApiError(response.status, await errorMessage(response));
    blob = await response.blob();
  }
  saveBlob(blob, filename);
}

/** Hand the browser a file to save. */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = Object.assign(document.createElement("a"), { href: url, download: filename });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
