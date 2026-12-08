export class ApiError extends Error {
  status: number;
  jobId?: string;

  constructor(message: string, status: number, jobId?: string) {
    super(message);
    this.status = status;
    this.jobId = jobId;
  }
}

type Options = RequestInit & { redirectOn401?: boolean };

function messageOf(payload: unknown): { message: string; jobId?: string } {
  if (!payload || typeof payload !== "object") return { message: "Request failed" };
  const detail = (payload as { detail?: unknown }).detail;
  if (typeof detail === "string") return { message: detail };
  if (detail && typeof detail === "object") {
    const record = detail as { message?: unknown; job_id?: unknown };
    const message = typeof record.message === "string" ? record.message : "Request failed";
    const jobId = typeof record.job_id === "string" ? record.job_id : undefined;
    return { message, jobId };
  }
  return { message: "Request failed" };
}

export async function api<T>(path: string, options: Options = {}): Promise<T> {
  const { redirectOn401 = true, headers, body, ...rest } = options;
  const response = await fetch(path, {
    ...rest,
    body,
    credentials: "include",
    headers: {
      ...(body ? { "Content-Type": "application/json" } : {}),
      ...headers,
    },
  });
  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = { detail: text.slice(0, 300) };
    }
  }
  if (response.status === 401 && redirectOn401 && !path.startsWith("/api/auth/login")) {
    if (!window.location.pathname.startsWith("/login")) {
      window.location.assign("/login");
    }
    throw new ApiError("Not authenticated", 401);
  }
  if (!response.ok) {
    const parsed = messageOf(payload);
    throw new ApiError(parsed.message, response.status, parsed.jobId);
  }
  return payload as T;
}

export function formatUtc(value: string | null | undefined): string {
  if (!value) return "—";
  return value.replace("T", " ").replace(".000Z", " UTC").replace("Z", " UTC");
}
