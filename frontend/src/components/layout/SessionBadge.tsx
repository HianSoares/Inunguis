"use client";

import { LogIn, LogOut, User } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";

import { fetchCurrentUser, logoutUser } from "@/lib/auth-api";
import { loadAuthSession } from "@/lib/auth-session";
import type { AuthUserProfile } from "@/types/auth";

export function SessionBadge() {
  const [user, setUser] = useState<AuthUserProfile | null>(null);
  const [isLoggingOut, setIsLoggingOut] = useState<boolean>(false);

  useEffect(() => {
    const stored = loadAuthSession();
    if (!stored) {
      return;
    }
    let cancelled = false;
    fetchCurrentUser()
      .then((profile) => {
        if (!cancelled) {
          setUser(profile);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setUser(stored.user);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleLogout = async (): Promise<void> => {
    setIsLoggingOut(true);
    const stored = loadAuthSession();
    await logoutUser(stored?.refreshToken);
    setUser(null);
    setIsLoggingOut(false);
  };

  if (!user) {
    return (
      <Link
        href="/login"
        className="inline-flex h-7 items-center gap-1.5 rounded border border-white/[0.08] bg-[#13161C] px-2.5 text-xs font-medium text-zinc-300 transition hover:bg-[#1A1E26] hover:text-zinc-100"
      >
        <LogIn className="h-3.5 w-3.5 text-emerald-400" strokeWidth={1.75} />
        <span>Entrar</span>
      </Link>
    );
  }

  return (
    <div className="inline-flex h-7 items-center gap-2 rounded border border-white/[0.08] bg-[#13161C] px-2.5 text-xs">
      <User className="h-3.5 w-3.5 text-zinc-400" strokeWidth={1.75} />
      <span className="max-w-[140px] truncate font-medium text-zinc-200">
        {user.display_name}
      </span>
      <span className="rounded border border-emerald-500/25 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-400">
        {user.role}
      </span>
      <button
        type="button"
        disabled={isLoggingOut}
        onClick={() => void handleLogout()}
        title="Encerrar sessão"
        aria-label="Encerrar sessão"
        className="inline-flex items-center text-zinc-400 transition hover:text-red-400 disabled:opacity-50"
      >
        <LogOut className="h-3.5 w-3.5" strokeWidth={1.75} />
      </button>
    </div>
  );
}
