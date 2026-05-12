'use client';
import useSWR from 'swr';
import { api } from '@/lib/api';

export default function KpisPage() {
  const { data, isLoading, error } = useSWR(
    'kpis-notifications',
    () => api.notificationKpis(),
    { refreshInterval: 60_000 },
  );

  return (
    <div>
      <h1 className="text-2xl font-semibold mb-1">Notification KPIs</h1>
      <p className="text-sm text-neutral-500 mb-6">
        NFR-M04 alerts fire when failure rate &gt; 5% for any payload_type/channel over 24h.
      </p>

      {isLoading && <p className="text-neutral-500">Loading…</p>}
      {error && <p className="text-red-600">{(error as Error).message}</p>}

      {data && (
        <div className="border border-neutral-200 rounded-xl overflow-hidden bg-white">
          <table className="w-full text-sm">
            <thead className="bg-neutral-50 text-left text-neutral-600">
              <tr>
                <th className="px-3 py-2 font-medium">Payload type</th>
                <th className="px-3 py-2 font-medium">Channel</th>
                <th className="px-3 py-2 font-medium text-right">Total (24h)</th>
                <th className="px-3 py-2 font-medium text-right">Failed</th>
                <th className="px-3 py-2 font-medium text-right">Failure rate</th>
              </tr>
            </thead>
            <tbody>
              {data.kpis.map((k, i) => {
                const rate = Number(k.rate ?? 0);
                const tone = rate >= 5 ? 'text-red-600' : rate >= 2 ? 'text-amber-700' : 'text-brand-700';
                return (
                  <tr key={i} className="border-t border-neutral-100">
                    <td className="px-3 py-2 font-mono text-xs">{k.payload_type}</td>
                    <td className="px-3 py-2">{k.channel}</td>
                    <td className="px-3 py-2 text-right">{k.total}</td>
                    <td className="px-3 py-2 text-right">{k.failed}</td>
                    <td className={`px-3 py-2 text-right font-medium ${tone}`}>{rate.toFixed(2)}%</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
