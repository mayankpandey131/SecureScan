
"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { LogOut, Loader2 } from "lucide-react";
import { authClient } from "@/lib/auth-client";

export default function LogoutButton() {
  const router = useRouter();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleLogout() {
    setLoading(true);
    setError("");

    try {
      const { error: logoutError } = await authClient.signOut();

      if (logoutError) {
        setError("Unable to logout. Please try again.");
        setLoading(false);
        return;
      }

      router.replace("/login");
      router.refresh();
    } catch (err) {
      console.error("Logout failed:", err);
      setError("Something went wrong. Please try again.");
      setLoading(false);
    }
  }

  return (
    <div className="space-y-2">
      <button
        type="button"
        onClick={handleLogout}
        disabled={loading}
        className="flex w-full items-center gap-3 rounded-lg border border-slate-800 px-4 py-3 text-sm font-medium text-red-400 transition hover:border-red-500/30 hover:bg-red-500/10 disabled:cursor-not-allowed disabled:opacity-50"
      >
        {loading ? (
          <Loader2 size={19} className="animate-spin" />
        ) : (
          <LogOut size={19} />
        )}

        {loading ? "Logging out..." : "Logout"}
      </button>

      {error && (
        <p className="px-2 text-xs text-red-400">
          {error}
        </p>
      )}
    </div>
  );
}
