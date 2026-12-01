import { handleDemoRequest } from './demo-fallback';

const CONFIGURED_API_URL = process.env.NEXT_PUBLIC_API_URL?.trim() || '';
const IS_DEMO_MODE = process.env.NEXT_PUBLIC_DEMO_MODE !== 'false';

let inMemoryAccessToken: string | null = null;
let usingStandaloneDemo = false;

export function isStandaloneDemoActive(): boolean {
  return usingStandaloneDemo;
}

export function setAccessToken(token: string | null) {
  inMemoryAccessToken = token;
}

export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

function resolveApiBase(): string | null {
  if (CONFIGURED_API_URL) return CONFIGURED_API_URL;
  if (typeof window !== 'undefined' && window.location.hostname === 'localhost') {
    return 'http://localhost:4000/api/v1';
  }
  return null;
}

async function tryRefreshAccessToken(apiBase: string): Promise<boolean> {
  try {
    const res = await fetch(`${apiBase}/auth/refresh`, {
      method: 'POST',
      credentials: 'include',
    });
    if (!res.ok) return false;
    const data = await res.json();
    if (data?.accessToken) {
      inMemoryAccessToken = data.accessToken;
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit & { skipAuthRefresh?: boolean } = {},
): Promise<T> {
  const apiBase = resolveApiBase();

  // Standalone Cloudflare Pages Portfolio Demo Mode (when no external API backend is configured)
  if (!apiBase && IS_DEMO_MODE) {
    usingStandaloneDemo = true;
    return handleDemoRequest<T>(path, options);
  }

  const effectiveBase = apiBase ?? 'http://localhost:4000/api/v1';
  const { skipAuthRefresh, headers, ...rest } = options;

  const buildHeaders = () => {
    const h = new Headers(headers);
    if (!(rest.body instanceof FormData) && !h.has('Content-Type')) {
      h.set('Content-Type', 'application/json');
    }
    if (inMemoryAccessToken) {
      h.set('Authorization', `Bearer ${inMemoryAccessToken}`);
    }
    return h;
  };

  let res: Response;
  try {
    res = await fetch(`${effectiveBase}${path}`, {
      ...rest,
      headers: buildHeaders(),
      credentials: 'include',
    });
  } catch (networkErr) {
    if (IS_DEMO_MODE) {
      usingStandaloneDemo = true;
      return handleDemoRequest<T>(path, options);
    }
    throw networkErr;
  }

  if (res.status === 401 && !skipAuthRefresh) {
    const refreshed = await tryRefreshAccessToken(effectiveBase);
    if (refreshed) {
      res = await fetch(`${effectiveBase}${path}`, {
        ...rest,
        headers: buildHeaders(),
        credentials: 'include',
      });
    }
  }

  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      msg = Array.isArray(errBody?.message)
        ? errBody.message.join(', ')
        : errBody?.message ?? msg;
    } catch {}
    throw new ApiError(res.status, msg);
  }

  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}
