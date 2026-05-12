'use client';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect } from 'react';
import { loadAccessToken, setAccessToken } from '@/lib/api';

const NAV = [
  { href: '/providers',  label: 'Providers'   },
  { href: '/cnic-queue', label: 'CNIC queue'  },
  { href: '/audit',      label: 'Audit logs'  },
  { href: '/kpis',       label: 'KPIs'        },
];

export default function AdminLayout({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const router = useRouter();
  useEffect(() => {
    if (!loadAccessToken()) router.replace('/');
  }, [router]);

  return (
    <div className="min-h-screen flex">
      <aside className="w-60 border-r border-neutral-200 bg-white p-4 flex flex-col">
        <div className="text-brand-700 font-semibold text-lg mb-6">MediLink Admin</div>
        <nav className="space-y-1 flex-1">
          {NAV.map((n) => {
            const active = path?.startsWith(n.href);
            return (
              <Link
                key={n.href}
                href={n.href}
                className={[
                  'block rounded-lg px-3 py-2 text-sm',
                  active ? 'bg-brand-50 text-brand-700 font-medium' : 'text-neutral-700 hover:bg-neutral-100',
                ].join(' ')}
              >
                {n.label}
              </Link>
            );
          })}
        </nav>
        <button
          className="text-xs text-neutral-500 hover:text-red-600 mt-4 text-left"
          onClick={() => { setAccessToken(null); router.replace('/'); }}
        >
          Sign out
        </button>
      </aside>
      <main className="flex-1 p-8 overflow-y-auto">{children}</main>
    </div>
  );
}
