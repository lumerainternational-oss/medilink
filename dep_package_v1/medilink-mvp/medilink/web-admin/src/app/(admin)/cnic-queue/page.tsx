'use client';
import useSWR from 'swr';
import { api } from '@/lib/api';
import { useState } from 'react';

export default function CnicQueuePage() {
  const { data, isLoading, error, mutate } = useSWR(
    'cnic-queue', () => api.cnicQueue(), { refreshInterval: 30_000 },
  );
  const [busy, setBusy] = useState<string | null>(null);

  async function decide(id: string, approved: boolean) {
    setBusy(id);
    try { await api.verifyPatient(id, approved); await mutate(); }
    finally { setBusy(null); }
  }

  if (isLoading) return <p className="text-neutral-500">Loading…</p>;
  if (error) return <p className="text-red-600">{(error as Error).message}</p>;
  if (!data) return null;

  return (
    <div>
      <h1 className="text-2xl font-semibold mb-1">CNIC verification</h1>
      <p className="text-sm text-neutral-500 mb-8">
        Patients are auto-OCR-matched at registration. Items here failed OCR or are flagged for human review.
      </p>
      {data.patients.length === 0 ? (
        <p className="text-sm text-neutral-500">Queue empty</p>
      ) : (
        <div className="border border-neutral-200 rounded-xl overflow-hidden bg-white">
          <table className="w-full text-sm">
            <thead className="bg-neutral-50 text-left text-neutral-600">
              <tr>
                <th className="px-3 py-2 font-medium">MR#</th>
                <th className="px-3 py-2 font-medium">Name</th>
                <th className="px-3 py-2 font-medium">DOB</th>
                <th className="px-3 py-2 font-medium">OCR</th>
                <th className="px-3 py-2 font-medium">Submitted</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.patients.map((p) => (
                <tr key={p.id} className="border-t border-neutral-100">
                  <td className="px-3 py-2 font-mono text-xs">{p.mr_number}</td>
                  <td className="px-3 py-2">{p.full_name}</td>
                  <td className="px-3 py-2">{p.dob}</td>
                  <td className="px-3 py-2">
                    {p.ocr_verified
                      ? <span className="inline-block rounded bg-brand-50 text-brand-700 px-2 py-0.5 text-xs">matched</span>
                      : <span className="inline-block rounded bg-amber-50 text-amber-700 px-2 py-0.5 text-xs">manual</span>}
                  </td>
                  <td className="px-3 py-2">{new Date(p.created_at).toLocaleString()}</td>
                  <td className="px-3 py-2 text-right whitespace-nowrap">
                    <button
                      disabled={busy === p.id}
                      onClick={() => decide(p.id, true)}
                      className="text-brand-700 hover:text-brand-600 mr-3 font-medium disabled:opacity-50"
                    >Approve</button>
                    <button
                      disabled={busy === p.id}
                      onClick={() => decide(p.id, false)}
                      className="text-red-600 hover:text-red-500 font-medium disabled:opacity-50"
                    >Suspend</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
