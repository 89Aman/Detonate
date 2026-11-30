import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Lock,
  PanelLeft,
} from "lucide-react";
import type { HealthStatus } from "../types";
import { DetonateLogo } from "./DetonateLogo";

interface Props {
  health: HealthStatus | null;
  onLogout: () => void;
  mobileNavOpen?: boolean;
  onToggleMobileNav?: () => void;
}

export function SecurityBanner({
  health,
  onLogout,
  mobileNavOpen = false,
  onToggleMobileNav,
}: Props) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;

    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        triggerRef.current?.focus();
      }
    };

    const handleClickOutside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        popoverRef.current &&
        !popoverRef.current.contains(target) &&
        triggerRef.current &&
        !triggerRef.current.contains(target)
      ) {
        setOpen(false);
      }
    };

    document.addEventListener("keydown", handleKey);
    document.addEventListener("mousedown", handleClickOutside);
    return () => {
      document.removeEventListener("keydown", handleKey);
      document.removeEventListener("mousedown", handleClickOutside);
    };
  }, [open]);

  return (
    <header className="h-12 shrink-0 border-b border-[#252c3d] bg-[#0b0e14]">
      <div className="h-full mx-auto px-2 sm:px-4 lg:px-5 flex items-center justify-between gap-3">
        <div className="flex items-center gap-1 sm:gap-2.5">
          {onToggleMobileNav && (
            <button
              type="button"
              onClick={onToggleMobileNav}
              aria-label="Toggle pull request sidebar"
              aria-expanded={mobileNavOpen}
              className="lg:hidden inline-flex items-center justify-center w-8 h-8 rounded-lg text-[#A8B3C2] hover:text-[#f1f5f9] hover:bg-[#181d2a] transition-colors"
            >
              <PanelLeft className="w-4 h-4" aria-hidden="true" strokeWidth={1.5} />
            </button>
          )}

          <div className="flex items-center gap-2 text-[#f1f5f9]">
            <DetonateLogo className="w-6 h-6 text-[#10b981]" />
            <span className="text-[17px] font-bold tracking-[-0.035em]">Detonate</span>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <div className="relative">
            <button
              ref={triggerRef}
              type="button"
              onClick={() => setOpen((prev) => !prev)}
              aria-expanded={open}
              aria-haspopup="dialog"
              className="inline-flex items-center gap-1 rounded-lg px-2 py-1.5 text-[12px] font-medium text-[#A8B3C2] hover:text-[#f1f5f9] hover:bg-[#181d2a]"
            >
              Environment
              <ChevronDown
                className={`w-3.5 h-3.5 opacity-75 transition-transform ${open ? "rotate-180" : ""}`}
                aria-hidden="true" strokeWidth={1.5}
              />
            </button>

            {open && (
              <div
                ref={popoverRef}
                role="dialog"
                aria-label="Sandbox infrastructure status"
                className="fixed right-4 top-[58px] sm:absolute sm:right-0 sm:top-full sm:mt-2 z-50 w-[300px] rounded-xl bg-[#181d2a] border border-[#252c3d] p-4 text-[12px]"
              >
                <div className="flex items-center justify-between pb-3 border-b border-[#252c3d]">
                  <span className="font-semibold text-[#f1f5f9] text-[13px]">Sandbox environment</span>
                  {health?.chamber_quarantined && <span className="text-[#F87171]">Quarantined</span>}

                </div>

                {health ? (
                  <dl className="divide-y divide-[#252c3d] pt-1">
                    <div className="py-2 flex items-center justify-between gap-2">
                      <dt className="text-[#94a3b8]">Control plane</dt>
                      <dd className="font-mono text-[#f1f5f9] truncate">{health.ctrl_sprite}</dd>
                    </div>
                    <div className="py-2 flex items-center justify-between gap-2">
                      <dt className="text-[#94a3b8]">GitHub connector</dt>
                      <dd className="inline-flex items-center gap-1.5 font-medium">
                        {health.github_connector_ok ? (
                          <>
                            <CheckCircle2 className="w-3.5 h-3.5 text-[#10b981]" aria-hidden="true" strokeWidth={1.5} />
                            <span className="text-[#A7F3D0]">
                              {health.github_user ? `@${health.github_user}` : "Connected"}
                            </span>
                          </>
                        ) : (
                          <>
                            <AlertTriangle className="w-3.5 h-3.5 text-[#FBBF24]" aria-hidden="true" strokeWidth={1.5} />
                            <span className="text-[#FDE68A]">Unavailable</span>
                          </>
                        )}
                      </dd>
                    </div>
                    <div className="py-2 flex items-center justify-between gap-2">
                      <dt className="text-[#94a3b8]">OpenRouter connector</dt>
                      <dd className="inline-flex items-center gap-1.5 font-medium">
                        {health.openrouter_connector_ok ? (
                          <>
                            <CheckCircle2 className="w-3.5 h-3.5 text-[#10b981]" aria-hidden="true" strokeWidth={1.5} />
                            <span className="text-[#A7F3D0]">Connected</span>
                          </>
                        ) : (
                          <>
                            <AlertTriangle className="w-3.5 h-3.5 text-[#FBBF24]" aria-hidden="true" strokeWidth={1.5} />
                            <span className="text-[#FDE68A]">Unavailable</span>
                          </>
                        )}
                      </dd>
                    </div>
                    <div className="py-2 flex items-center justify-between gap-2">
                      <dt className="text-[#94a3b8]">Blast chamber</dt>
                      <dd className="font-mono text-[#f1f5f9] truncate">{health.chamber_sprite}</dd>
                    </div>
                    <div className="py-2 flex items-center justify-between gap-2">
                      <dt className="text-[#94a3b8]">Chamber connectors</dt>
                      <dd className="inline-flex items-center gap-1.5 font-medium text-[#A7F3D0]">
                        <Lock className="w-3.5 h-3.5 text-[#10b981]" aria-hidden="true" strokeWidth={1.5} />
                        <span>None (403 isolated)</span>
                      </dd>
                    </div>
                    <div className="py-2 flex items-center justify-between gap-2">
                      <dt className="text-[#94a3b8]">Base checkpoint</dt>
                      <dd className="font-mono text-[#A8B3C2] tabular-nums">
                        {health.pristine_base_checkpoint_id || "Unset"}
                      </dd>
                    </div>
                  </dl>
                ) : (
                  <p className="pt-3 text-[#94a3b8]">Connecting to sandbox health endpoint…</p>
                )}

                {health?.detail && (
                  <p className="mt-2 pt-2 border-t border-[#252c3d] text-[#94a3b8] leading-relaxed">
                    {health.detail}
                  </p>
                )}
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={onLogout}
            className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[12px] font-medium text-[#A8B3C2] hover:text-[#f1f5f9] hover:bg-[#181d2a] transition-colors"
            title="Lock session" aria-label="Lock session"
          >
            <Lock className="w-3.5 h-3.5" aria-hidden="true" strokeWidth={1.5} />
            <span className="hidden sm:inline">Lock</span>
          </button>
        </div>
      </div>
    </header>
  );
}
