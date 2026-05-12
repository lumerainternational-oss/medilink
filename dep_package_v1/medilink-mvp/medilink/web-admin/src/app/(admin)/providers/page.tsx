'use client';
import useSWR from 'swr';
import { api } from '@/lib/api';
import { useState } from 'react';

export default function ProvidersPage() {
  const { data, error, isLoading, mutate } = useSWR(
    'pending-providers',
    () => api.pendingProviders(),
    { refreshInterval: 15_000 },
  );
  const [busy, setBusy] = useState<string | null>(null);

  async function decide(type: 'doctor'|'pharmacy'|'lab', id: string, approved: boolean) {
    setBusy(`${type}:${id}`);
    try {
      await api.verifyProvider(type, id, approved);
      await mutate();
    } finally { setBusy(null); }
  }

  if (isLoading) return <p className="text-neutral-500">Loading…</p>;
  if (error) return <p className="text-red-600">{(error as Error).message}</p>;
  if (!data) return null;

  const Section = ({ title, rows, type, columns }: {
    title: string; type: 'doctor'|'pharmacy'|'lab';
    rows: Array<Record<string, unknown>>;
    columns: Array<{ key: string; label: string }>;
  }) => (
    <section className="mb-10">
      <h2 className="text-lg font-semibold mb-3">{title} <span className="text-neutral-400 text-sm font-normal">({rows.length})</span></h2>
      {rows.length === 0 ? (
        <p className="text-sm text-neutral-500">Queue empty</p>
      ) : (
        <div className="border border-neutral-200 rounded-xl overflow-hidden bg-white">
          <table className="w-full text-sm">
            <thead className="bg-neutral-50 text-left text-neutral-600">
              <tr>
                {columns.map((c) => <th key={c.key} className="px-3 py-2 font-medium">{c.label}</th>)}
                <th className="px-3 py-2"></th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={String(r.id)} className="border-t border-neutral-100">
                  {columns.map((c) => (
                    <td key={c.key} className="px-3 py-2">
                      {c.key === 'created_at'
                        ? new Date(String(r[c.key])).toLocaleString()
                        : String(r[c.key] ?? '—')}
                    </td>
                  ))}
                  <td className="px-3 py-2 text-right whitespace-nowrap">
                    <button
                      disabled={busy === `${type}:${r.id}`}
                      onClick={() => decide(type, String(r.id), true)}
                      className="text-brand-700 hover:text-brand-600 mr-3 font-medium disabled:opacity-50"
                    >Approve</button>
                    <button
                      disabled={busy === `${type}:${r.id}`}
                      onClick={() => decide(type, String(r.id), false)}
                      className="text-red-600 hover:text-red-500 font-medium disabled:opacity-50"
                    >Reject</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );

  return (
    <div>
      <h1 className="text-2xl font-semibold mb-1">Provider verification</h1>
      <p className="text-sm text-neutral-500 mb-8">SLA: 48 hours from submission. Approving a doctor issues their PKI signing key.</p>
      <Section
        title="Doctors (PMDC review)"
        type="doctor"
        rows={data.doctors}
        columns={[
          { key: 'full_name', label: 'Name' },
          { key: 'pmdc_number', label: 'PMDC#' },
          { key: 'specialization', label: 'Specialization' },
          { key: 'created_at', label: 'Submitted' },
        ]}
      />
      <Section
        title="Pharmacies (DRAP review)"
        type="pharmacy"
        rows={data.pharmacies}
        columns={[
          { key: 'name', label: 'Name' },
          { key: 'drap_number', label: 'DRAP#' },
          { key: 'address', label: 'Address' },
          { key: 'created_at', label: 'Submitted' },
        ]}
      />
      <Section
        title="Labs"
        type="lab"
        rows={data.labs}
        columns={[
          { key: 'name', label: 'Name' },
          { key: 'drap_number', label: 'DRAP#' },
          { key: 'address', label: 'Address' },
          { key: 'created_at', label: 'Submitted' },
        ]}
      />
    </div>
  );
}
