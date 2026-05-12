/**
 * Typed API client for the admin portal.
 *
 * All calls go through Next.js' /api/proxy rewrite so the browser never has
 * to know the API host directly (mitigates CORS pain in dev + lets us put a
 * single auth/refresh interceptor here without exposing the access token).
 */

const BASE = '/api/proxy';

let accessToken: string | null = null;

export function setAccessToken(token: string | null) {
  accessToken = token;
  if (typeof window !== 'undefined') {
    if (token) localStorage.setItem('medilink_admin_token', token);
    else       localStorage.removeItem('medilink_admin_token');
  }
}

export function loadAccessToken(): string | null {
  if (accessToken) return accessToken;
  if (typeof window === 'undefined') return null;
  accessToken = localStorage.getItem('medilink_admin_token');
  return accessToken;
}

interface ApiEnvelope<T> {
  success: boolean;
  data: T | null;
  error: { code: string; message: string; details?: unknown } | null;
  meta: { requestId: string };
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const token = loadAccessToken();
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const env: ApiEnvelope<T> = await res.json();
  if (!res.ok || !env.success) {
    const message = env.error?.message ?? `HTTP ${res.status}`;
    const e = new Error(message) as Error & { code?: string; status?: number };
    e.code = env.error?.code;
    e.status = res.status;
    throw e;
  }
  return env.data as T;
}

export const api = {
  // Auth
  otpSend: (phone: string) => request<{ sent: true }>('POST', '/auth/otp/send', { phone }),
  otpVerify: (phone: string, code: string) =>
    request<{ access_token: string; refresh_token: string; user_type: string }>(
      'POST', '/auth/otp/verify', { phone, code },
    ),

  // Providers
  pendingProviders: () => request<{
    doctors: Array<{ id: string; full_name: string; pmdc_number: string; specialization: string; pmdc_doc_key: string; created_at: string }>;
    pharmacies: Array<{ id: string; name: string; drap_number: string; address: string; created_at: string }>;
    labs: Array<{ id: string; name: string; drap_number: string; address: string; created_at: string }>;
  }>('GET', '/admin/providers/pending'),

  verifyProvider: (
    type: 'doctor' | 'pharmacy' | 'lab' | 'imaging_centre',
    id: string,
    approved: boolean,
    reason?: string,
  ) => request<{ changed: boolean }>('PATCH', `/admin/providers/${type}/${id}/verify`, { approved, reason }),

  // Patients CNIC
  cnicQueue: () => request<{ patients: Array<{ id: string; mr_number: string; full_name: string; dob: string; created_at: string; ocr_verified: boolean }> }>(
    'GET', '/admin/cnic-queue',
  ),
  verifyPatient: (id: string, approved: boolean) =>
    request<{ status: string }>('PATCH', `/admin/patients/${id}/verify`, { approved }),

  // Audit
  auditLogs: (params: Record<string, string>) => {
    const qs = new URLSearchParams(params).toString();
    return request<{ entries: Array<{
      id: string; actor_id: string; actor_role: string; action: string;
      resource_type: string | null; resource_id: string | null;
      patient_id: string | null; ip: string | null;
      created_at: string; metadata: unknown;
    }> }>('GET', `/admin/audit-logs?${qs}`);
  },

  // KPIs
  notificationKpis: () => request<{ kpis: Array<{
    payload_type: string; channel: string; total: string; failed: string; rate: number | null;
  }> }>('GET', '/admin/kpis/notifications'),
};
