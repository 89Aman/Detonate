import { AlertTriangle, CheckCircle2, Lock, LogOut, Shield, ShieldAlert } from "lucide-react";
import type { HealthStatus } from "../types";

interface Props {
  health: HealthStatus | null;
  onLogout: () => void;
}

export function SecurityBanner({ health, onLogout }: Props) {
  return (
    <header className="border-b border-slate-800/90 bg-slate-950/90 backdrop-blur px-4 lg:px-6 py-3">
      <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="h-9 w-9 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-bold text-slate-100 tracking-tight">DETONATE</span>
              <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                Fly.io Sprites · 2-Sprite Core
              </span>
            </div>
            <p className="text-xs text-slate-400">Zero-Secret Personal PR Detonation Agent</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5">
            {health?.github_connector_ok && health?.openrouter_connector_ok ? (
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            ) : (
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
            )}
            <span className="text-slate-300">{health?.ctrl_sprite ?? "ctrl-detonate"}:</span>
            <span className={health?.github_connector_ok ? "text-emerald-400" : "text-amber-400"}>
              GitHub {health?.github_connector_ok ? "✓" : "?"}
            </span>
            <span className="text-slate-600">·</span>
            <span className={health?.openrouter_connector_ok ? "text-emerald-400" : "text-amber-400"}>
              OpenRouter {health?.openrouter_connector_ok ? "✓" : "?"}
            </span>
            <span className="text-slate-600">·</span>
            <span className="text-cyan-300">Zero Unpack</span>
          </div>

          <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5">
            {health?.chamber_quarantined ? (
              <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
            ) : (
              <Lock className="w-3.5 h-3.5 text-cyan-400" />
            )}
            <span className="text-slate-300">{health?.chamber_sprite ?? "chamber-detonate"}:</span>
            <span className="text-emerald-400">Connectors NONE (403)</span>
            <span className="text-slate-600">·</span>
            <span className="text-slate-300">
              Base {health?.pristine_base_checkpoint_id ? health.pristine_base_checkpoint_id.slice(0, 10) : "unset"}
            </span>
          </div>

          <button
            type="button"
            onClick={onLogout}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 hover:bg-slate-800 px-2.5 py-1.5 text-slate-300 transition focus:outline-none focus:ring-2 focus:ring-cyan-500"
            title="Lock session"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Lock</span>
          </button>
        </div>
      </div>
    </header>
  );
}
