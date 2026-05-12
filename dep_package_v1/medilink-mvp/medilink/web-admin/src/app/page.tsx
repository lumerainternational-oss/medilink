'use client';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, setAccessToken } from '@/lib/api';

export default function LoginPage() {
  const router = useRouter();
  const [phone, setPhone] = useState('+923000000000');
  const [code, setCode] = useState('');
  const [stage, setStage] = useState<'phone' | 'otp'>('phone');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function sendOtp() {
    setBusy(true); setErr(null);
    try { await api.otpSend(phone); setStage('otp'); }
    catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  }
  async function verify() {
    setBusy(true); setErr(null);
    try {
      const r = await api.otpVerify(phone, code);
      setAccessToken(r.access_token);
      router.push('/providers');
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  }

  return (
    <main className="min-h-screen grid place-items-center px-4">
      <div className="w-full max-w-sm bg-white rounded-xl border border-neutral-200 p-6 shadow-sm">
        <h1 className="text-xl font-semibold text-brand-700">MediLink Admin</h1>
        <p className="text-sm text-neutral-500 mt-1 mb-6">Sign in to verify providers and review audit history</p>

        {stage === 'phone' && (
          <>
            <label className="block text-sm font-medium mb-1">Phone</label>
            <input
              className="w-full border rounded-lg px-3 py-2 mb-4 focus:outline-brand-500"
              value={phone} onChange={(e) => setPhone(e.target.value)}
              placeholder="+923xxxxxxxxx"
            />
            <button
              disabled={busy}
              onClick={sendOtp}
              className="w-full bg-brand-500 hover:bg-brand-600 text-white py-2 rounded-lg disabled:opacity-50"
            >
              {busy ? 'Sending…' : 'Send OTP'}
            </button>
          </>
        )}

        {stage === 'otp' && (
          <>
            <label className="block text-sm font-medium mb-1">6-digit code</label>
            <input
              className="w-full border rounded-lg px-3 py-2 mb-4 tracking-widest text-center text-lg font-mono"
              value={code} onChange={(e) => setCode(e.target.value)} maxLength={6}
            />
            <button
              disabled={busy || code.length !== 6}
              onClick={verify}
              className="w-full bg-brand-500 hover:bg-brand-600 text-white py-2 rounded-lg disabled:opacity-50"
            >
              {busy ? 'Verifying…' : 'Verify & sign in'}
            </button>
            <button
              onClick={() => { setStage('phone'); setCode(''); }}
              className="w-full mt-2 text-sm text-neutral-500 hover:text-neutral-800"
            >
              Use a different number
            </button>
          </>
        )}

        {err && <p className="mt-4 text-sm text-red-600">{err}</p>}
        <p className="mt-6 text-xs text-neutral-400">
          Dev tip: the console OTP provider logs the 6-digit code in the server stdout.
        </p>
      </div>
    </main>
  );
}
