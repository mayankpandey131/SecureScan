
import { Suspense, type ReactNode } from "react";
import { headers } from "next/headers";
import { redirect } from "next/navigation";

import { auth } from "@/lib/auth";

// Skip Instant Navigation validation for this protected route.
export const instant = false;

async function DashboardAuthGuard({
  children,
}: {
  children: ReactNode;
}) {
  const session = await auth.api.getSession({
    headers: await headers(),
  });

  if (!session) {
    redirect("/login");
  }

  return <>{children}</>;
}

export default function DashboardLayout({
  children,
}: {
  children: ReactNode;
}) {
  return (
    <Suspense
      fallback={
        <div className="flex min-h-screen items-center justify-center bg-[#080D1B] text-white">
          Loading SecureScan Dashboard...
        </div>
      }
    >
      <DashboardAuthGuard>
        {children}
      </DashboardAuthGuard>
    </Suspense>
  );
}
