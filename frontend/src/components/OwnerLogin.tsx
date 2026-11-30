import React, { useState } from "react";
import { Lock } from "lucide-react";
import { DetonateLogo } from "./DetonateLogo";

interface Props {
  onLogin: (token: string) => Promise<void>;
}

export function OwnerLogin({ onLogin }: Props) {
  const [token, setToken] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      await onLogin(token.trim());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not verify token. Check your owner token and try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-6 bg-[#0b0e14]">
      <div className="w-full max-w-sm rounded-xl border border-[#252c3d] bg-[#121620] p-6">
        <div className="flex items-center gap-3 mb-6">
          <div className="h-9 w-9 rounded-lg bg-[#181d2a] flex items-center justify-center text-[#f1f5f9] shrink-0">
            <DetonateLogo className="w-[18px] h-[18px]" />
          </div>
          <div>
            <h1 className="text-[18px] font-semibold text-[#f1f5f9] tracking-[-0.02em] leading-snug">
              Sign in to Detonate
            </h1>
            <p className="text-[12px] text-[#94a3b8]">Personal PR security sandbox</p>
          </div>
        </div>

        <form onSubmit={submit} className="space-y-4">
          <div>
            <label htmlFor="owner-token" className="block text-[13px] font-medium text-[#A8B3C2] mb-1.5">
              Owner token
            </label>
            <div className="relative">
              <Lock
                className="w-4 h-4 text-[#94a3b8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true" strokeWidth={1.5}
              />
              <input
                id="owner-token"
                type="password"
                autoComplete="current-password"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Enter your owner token"
                required
                className="w-full rounded-lg border border-[#252c3d] hover:border-[#323B4B] focus:border-[#10b981] focus:outline-none bg-[#0b0e14] pl-9 pr-3 py-2 text-[14px] text-[#f1f5f9] transition-colors"
              />
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-[rgba(248,113,113,0.28)] bg-[rgba(239,68,68,0.09)] px-3 py-2 text-[12px] text-[#FECACA]"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={busy || !token.trim()}
            className="w-full rounded-lg bg-[#f1f5f9] hover:bg-white disabled:opacity-45 disabled:cursor-not-allowed text-[#0b0e14] font-medium py-2 text-[14px] transition-colors"
          >
            {busy ? "Verifying…" : "Unlock"}
          </button>
        </form>
      </div>
    </div>
  );
}
