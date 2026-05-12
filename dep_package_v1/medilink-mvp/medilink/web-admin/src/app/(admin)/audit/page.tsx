'use client';
import useSWR from 'swr';
import { api } from '@/lib/api';
import { useState } from 'react';

export default function AuditPage() {
  const [filters, setFilters] = useState({ actor_role: '', action: '', limit: '100' });
  const params = Object.fromEntries(Object.entries(filters).filter(([, v]) => v));
  const { data, isLoading, error } = useSWR(
    ['audit', JSON.stringify(params)],
    () => api.auditLogs(params),
    { refreshInterval: 0 },
  );

  return (
    <div>
      <h1 className="text-2xl font-semibold mb-1">Audit explorer</h1>
      <p className="text-sm text-neutral-500 mb-6">
        Immutable append-only log. medilink_app role cannot delete or update these rows by design.
      </p>

      <div className="flex gap-3 mb-6">
        <select
          value={filters.actor_role}
          onChange={(e) => setFilters({ ...filters, actor_role: e.target.value })}
          className="border rounded-lg px-3 py-2 text-sm"
        >
          <option value="">All roles</option>
          <option value="patient">patient</option>
          <option value="doctor">doctor</option>
          <option value="pharmacy">pharmacy</option>
          <option value="lab">lab</option>
          <option value="admin">admin</option>
          <option value="system">system</option>
        </select>
        <input
          placeholder="Action contains…"
          className="border rounded-lg px-3 py-2 text-sm flex-1"
          value={filters.action}
          onChange={(e) => setFilters({ ...filters, action: e.target.value })}
        />
      </div>

      {isLoading && <p className="text-neutral-500">Loading…</p>}
      {error && <p className="text-red-600">{(error as Error).message}</p>}

      {data && (
        <div className="border border-neutral-200 rounded-xl overflow-hidden bg-white">
          <table className="w-full text-sm">
            <thead className="bg-neutral-50 text-left text-neutral-600">
              <tr>
                <th className="px-3 py-2 font-medium">When</th>
                <th className="px-3 py-2 font-medium">Role</th>
                <th className="px-3 py-2 font-medium">Action</th>
                <th className="px-3 py-2 font-medium">Resource</th>
                <th className="px-3 py-2 font-medium">IP</th>
              </tr>
            </thead>
            <tbody>
              {data.entries.map((e) => (
                <tr key={e.id} className="border-t border-neutral-100">
                  <td className="px-3 py-2 whitespace-nowrap text-xs text-neutral-500">{new Date(e.created_at).toLocaleString()}</td>
                  <td className="px-3 py-2">{e.actor_role}</td>
                  <td className="px-3 py-2 font-mono text-xs">{e.action}</td>
                  <td className="px-3 py-2 font-mono text-xs">{e.resource_type ?? ''}/{e.resource_id?.slice(0,8) ?? ''}</td>
                  <td className="px-3 py-2 text-xs text-neutral-500">{e.ip ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
