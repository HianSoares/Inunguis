"use client";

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
        className="inline-flex items-center rounded-full border border-sky-500/40 bg-sky-500/15 px-3 py-1 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25"
      >
        Entrar (/login)
      </Link>
    );
  }

  return (
    <div className="inline-flex items-center gap-2 rounded-full border border-soc-border bg-soc-surfaceAlt px-3 py-1 text-xs">
      <span className="font-semibold text-white">{user.display_name}</span>
      <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 font-mono text-[11px] text-emerald-200">
        {user.role}
      </span>
      <button
        type="button"
        disabled={isLoggingOut}
        onClick={() => void handleLogout()}
        className="text-red-300 hover:underline disabled:opacity-50"
      >
        {isLoggingOut ? "Saindo..." : "Sair"}
      </button>
    </div>
  );
}
