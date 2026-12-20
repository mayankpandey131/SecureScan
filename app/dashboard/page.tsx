
import { headers } from "next/headers";
import { redirect } from "next/navigation";

import {
  ShieldCheck,
  LayoutDashboard,
  Globe,
  ScanLine,
  FileText,
  Settings,
  Bell,
  Search,
  Plus,
  ArrowUpRight,
  AlertTriangle,
  CheckCircle2,
  Activity,
  ShieldAlert,
  Menu,
} from "lucide-react";

import prisma from "@/lib/prisma";
import { auth } from "@/lib/auth";
import LogoutButton from "@/components/logout-button";

export const instant = false;

// Sidebar navigation
const navigation = [
  {
    name: "Overview",
    icon: LayoutDashboard,
    href: "/dashboard",
    active: true,
  },
  {
    name: "Websites",
    icon: Globe,
    href: "/dashboard/websites",
    active: false,
  },
  {
    name: "Scan History",
    icon: ScanLine,
    href: "/dashboard/scans",
    active: false,
  },
  {
    name: "Reports",
    icon: FileText,
    href: "/dashboard/reports",
    active: false,
  },
  {
    name: "Settings",
    icon: Settings,
    href: "/dashboard/settings",
    active: false,
  },
];

// Calculate risk level
function getRiskLevel(severities: string[]) {
  if (
    severities.includes("CRITICAL") ||
    severities.includes("HIGH")
  ) {
    return "High Risk";
  }

  if (severities.includes("MEDIUM")) {
    return "Medium Risk";
  }

  if (severities.length === 0) {
    return "No findings";
  }

  return "Low Risk";
}

// Risk badge styling
function getRiskStyle(level: string) {
  switch (level) {
    case "High Risk":
      return "bg-red-500/10 text-red-400";

    case "Medium Risk":
      return "bg-yellow-500/10 text-yellow-400";

    case "Low Risk":
      return "bg-emerald-500/10 text-emerald-400";

    default:
      return "bg-slate-500/10 text-slate-400";
  }
}

// Scan status styling
function getStatusStyle(status: string) {
  switch (status) {
    case "COMPLETED":
      return "text-emerald-400";

    case "FAILED":
      return "text-red-400";

    case "RUNNING":
      return "text-blue-400";

    default:
      return "text-yellow-400";
  }
}

// Format scan status
function formatStatus(status: string) {
  return status.charAt(0) + status.slice(1).toLowerCase();
}

// Format date
function formatDate(date: Date) {
  return date.toLocaleDateString("en-IN", {
    day: "2-digit",
    month: "short",
    year: "numeric",
  });
}

// Dashboard Page
export default async function DashboardPage() {

  // Verify current user's session
  const session = await auth.api.getSession({
    headers: await headers(),
  });

  // Redirect unauthenticated users
  if (!session) {
    redirect("/login");
  }

  // Authenticated user's ID
  const userId = session.user.id;

  // Fetch only current user's dashboard data
  const [
    totalWebsites,
    totalScans,
    highRiskIssues,
    scoreAggregate,
    scoredScanCount,
    recentScans,
    recentFindings,
  ] = await Promise.all([

    // 1. Total websites
    prisma.website.count({
      where: {
        userId,
      },
    }),

    // 2. Total scans
    prisma.scan.count({
      where: {
        website: {
          is: {
            userId,
          },
        },
      },
    }),

    // 3. High and critical findings
    prisma.finding.count({
      where: {
        severity: {
          in: ["HIGH", "CRITICAL"],
        },
        scan: {
          is: {
            website: {
              is: {
                userId,
              },
            },
          },
        },
      },
    }),

    // 4. Average security score
    prisma.scan.aggregate({
      where: {
        status: "COMPLETED",
        score: {
          not: null,
        },
        website: {
          is: {
            userId,
          },
        },
      },
      _avg: {
        score: true,
      },
    }),

    // 5. Completed scans with a score
    prisma.scan.count({
      where: {
        status: "COMPLETED",
        score: {
          not: null,
        },
        website: {
          is: {
            userId,
          },
        },
      },
    }),

    // 6. Latest five scans
    prisma.scan.findMany({
      where: {
        website: {
          is: {
            userId,
          },
        },
      },
      orderBy: {
        startedAt: "desc",
      },
      take: 5,
      include: {
        website: {
          select: {
            domain: true,
          },
        },
        findings: {
          select: {
            severity: true,
          },
        },
      },
    }),

    // 7. Latest five findings
    prisma.finding.findMany({
      where: {
        scan: {
          is: {
            website: {
              is: {
                userId,
              },
            },
          },
        },
      },
      orderBy: {
        createdAt: "desc",
      },
      take: 5,
      include: {
        scan: {
          select: {
            website: {
              select: {
                domain: true,
              },
            },
          },
        },
      },
    }),
  ]);

  // Calculate average score
  const averageScore =
    scoreAggregate._avg.score === null
      ? null
      : Math.round(scoreAggregate._avg.score);

  // Overall security posture
  const securityPosture =
    averageScore === null
      ? "Not assessed"
      : averageScore >= 80
        ? "Good"
        : averageScore >= 60
          ? "Needs improvement"
          : "At risk";

  // Dashboard statistics
  const stats = [
    {
      title: "Total Websites",
      value: totalWebsites.toString(),
      change: "Your registered websites",
      icon: Globe,
      color: "text-blue-400",
    },
    {
      title: "Total Scans",
      value: totalScans.toString(),
      change: "Your scan records",
      icon: ScanLine,
      color: "text-purple-400",
    },
    {
      title: "High Risk Issues",
      value: highRiskIssues.toString(),
      change: "High and critical findings",
      icon: AlertTriangle,
      color: "text-red-400",
    },
    {
      title: "Average Score",
      value:
        averageScore === null
          ? "—"
          : `${averageScore}/100`,
      change:
        averageScore === null
          ? "No completed scores yet"
          : "Your completed scans average",
      icon: ShieldCheck,
      color: "text-emerald-400",
    },
  ];

  return (
    <main className="min-h-screen bg-[#080D1B] text-white">

      <div className="flex min-h-screen">

        {/* Sidebar */}
        <aside className="hidden w-64 shrink-0 border-r border-slate-800 bg-[#0B1222] p-6 md:flex md:flex-col">

          {/* Logo */}
          <a
            href="/dashboard"
            className="mb-12 flex items-center gap-3"
          >
            <ShieldCheck className="h-8 w-8 text-emerald-400" />

            <span className="text-xl font-bold tracking-tight">
              SecureScan
            </span>
          </a>

          <p className="mb-4 text-xs font-semibold uppercase tracking-widest text-slate-500">
            Main Menu
          </p>

          {/* Navigation */}
          <nav className="flex flex-col gap-2">

            {navigation.map((item) => {
              const Icon = item.icon;

              return (
                <a
                  key={item.name}
                  href={item.href}
                  className={`flex items-center gap-3 rounded-lg px-4 py-3 text-sm transition ${
                    item.active
                      ? "bg-emerald-500/10 text-emerald-400"
                      : "text-slate-400 hover:bg-slate-800 hover:text-white"
                  }`}
                >
                  <Icon size={19} />
                  {item.name}
                </a>
              );
            })}

          </nav>

          {/* Sidebar Bottom */}
          <div className="mt-auto space-y-3">

            <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">

              <ShieldAlert className="mb-3 h-6 w-6 text-emerald-400" />

              <h3 className="text-sm font-semibold">
                Security matters
              </h3>

              <p className="mt-2 text-xs leading-5 text-slate-400">
                Regularly review your website security configuration.
              </p>

            </div>

            {/* Logout */}
            <LogoutButton />

          </div>

        </aside>

        {/* Main Content */}
        <section className="min-w-0 flex-1">

          {/* Top Navbar */}
          <header className="flex h-20 items-center justify-between border-b border-slate-800 px-5 md:px-8">

            <div className="flex items-center gap-3">

              <Menu className="h-5 w-5 text-slate-400 md:hidden" />

              <div>
                <h1 className="text-xl font-bold">
                  Dashboard
                </h1>

                <p className="text-xs text-slate-500">
                  Welcome back! Here is your security overview.
                </p>
              </div>

            </div>

            <div className="flex items-center gap-4">

              <button
                type="button"
                aria-label="Search"
                className="hidden rounded-lg border border-slate-700 p-2 text-slate-400 hover:text-white sm:block"
              >
                <Search size={18} />
              </button>

              <button
                type="button"
                aria-label="Notifications"
                className="relative rounded-lg border border-slate-700 p-2 text-slate-400 hover:text-white"
              >
                <Bell size={18} />
              </button>

              <div className="flex h-9 w-9 items-center justify-center rounded-full bg-emerald-500/20 text-sm font-bold text-emerald-400">
                {session.user.name?.charAt(0).toUpperCase() || "U"}
              </div>

            </div>

          </header>

          {/* Dashboard Body */}
          <div className="space-y-8 p-5 md:p-8">

            {/* Page Heading */}
            <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">

              <div>
                <h2 className="text-2xl font-bold">
                  Security Overview
                </h2>

                <p className="mt-1 text-sm text-slate-400">
                  Monitor your website security posture.
                </p>
              </div>

              <a
                href="/dashboard/websites"
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500 px-5 py-3 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400"
              >
                <Plus size={18} />
                Add Website
              </a>

            </div>

            {/* Statistics Cards */}
            <div className="grid gap-5 sm:grid-cols-2 xl:grid-cols-4">

              {stats.map((stat) => {
                const Icon = stat.icon;

                return (
                  <div
                    key={stat.title}
                    className="rounded-xl border border-slate-800 bg-[#10192B] p-5"
                  >

                    <div className="flex items-center justify-between">

                      <p className="text-sm text-slate-400">
                        {stat.title}
                      </p>

                      <Icon className={`h-5 w-5 ${stat.color}`} />

                    </div>

                    <h3 className="mt-5 text-3xl font-bold">
                      {stat.value}
                    </h3>

                    <p className="mt-2 text-xs text-slate-500">
                      {stat.change}
                    </p>

                  </div>
                );
              })}

            </div>

            {/* Security Score and Quick Actions */}
            <div className="grid gap-5 lg:grid-cols-3">

              {/* Overall Security Score */}
              <div className="rounded-xl border border-slate-800 bg-[#10192B] p-6 lg:col-span-2">

                <div className="flex items-center justify-between">

                  <div>
                    <h3 className="text-lg font-semibold">
                      Overall Security Score
                    </h3>

                    <p className="mt-1 text-sm text-slate-400">
                      Based on completed scans with a score
                    </p>
                  </div>

                  <Activity className="h-5 w-5 text-emerald-400" />

                </div>

                <div className="mt-8 flex flex-col items-center gap-6 sm:flex-row">

                  <div className="flex h-40 w-40 shrink-0 items-center justify-center rounded-full border-[12px] border-emerald-500/80">

                    <div className="text-center">

                      <p className="text-4xl font-bold">
                        {averageScore === null
                          ? "—"
                          : averageScore}
                      </p>

                      <p className="text-xs text-slate-400">
                        out of 100
                      </p>

                    </div>

                  </div>

                  <div className="space-y-3">

                    <div className="flex items-center gap-2">

                      {averageScore !== null && averageScore >= 80 ? (
                        <CheckCircle2 className="h-5 w-5 text-emerald-400" />
                      ) : (
                        <AlertTriangle className="h-5 w-5 text-yellow-400" />
                      )}

                      <span className="text-sm text-slate-300">
                        Overall posture: {securityPosture}
                      </span>

                    </div>

                    <p className="max-w-md text-sm leading-6 text-slate-400">

                      {averageScore === null
                        ? "Your security score will appear here after completed scans have been scored."
                        : `Average score calculated from ${scoredScanCount} completed scan${scoredScanCount === 1 ? "" : "s"}.`}

                    </p>

                  </div>

                </div>

              </div>

              {/* Quick Actions */}
              <div className="rounded-xl border border-slate-800 bg-[#10192B] p-6">

                <h3 className="text-lg font-semibold">
                  Quick Actions
                </h3>

                <div className="mt-6 space-y-4">

                  <a
                    href="/dashboard/websites"
                    className="flex items-center justify-between rounded-lg bg-slate-800 p-4 transition hover:bg-slate-700"
                  >

                    <div className="flex items-center gap-3">
                      <Globe className="h-5 w-5 text-emerald-400" />
                      <span className="text-sm">Add Website</span>
                    </div>

                    <ArrowUpRight size={17} />

                  </a>

                  <a
                    href="/dashboard/websites"
                    className="flex items-center justify-between rounded-lg bg-slate-800 p-4 transition hover:bg-slate-700"
                  >

                    <div className="flex items-center gap-3">
                      <ScanLine className="h-5 w-5 text-blue-400" />
                      <span className="text-sm">Start New Scan</span>
                    </div>

                    <ArrowUpRight size={17} />

                  </a>

                  <a
                    href="/dashboard/reports"
                    className="flex items-center justify-between rounded-lg bg-slate-800 p-4 transition hover:bg-slate-700"
                  >

                    <div className="flex items-center gap-3">
                      <FileText className="h-5 w-5 text-purple-400" />
                      <span className="text-sm">View Reports</span>
                    </div>

                    <ArrowUpRight size={17} />

                  </a>

                </div>

              </div>

            </div>

            {/* Recent Scans */}
            <div className="rounded-xl border border-slate-800 bg-[#10192B] p-6">

              <div className="mb-6 flex items-center justify-between">

                <div>
                  <h3 className="text-lg font-semibold">
                    Recent Scans
                  </h3>

                  <p className="mt-1 text-sm text-slate-400">
                    Latest website security assessments
                  </p>
                </div>

                <a
                  href="/dashboard/scans"
                  className="text-sm text-emerald-400 hover:text-emerald-300"
                >
                  View All
                </a>

              </div>

              <div className="overflow-x-auto">

                <table className="w-full min-w-[650px] text-left text-sm">

                  <thead>
                    <tr className="border-b border-slate-800 text-xs text-slate-500">

                      <th className="pb-4 font-medium">Website</th>
                      <th className="pb-4 font-medium">Scan Date</th>
                      <th className="pb-4 font-medium">Score</th>
                      <th className="pb-4 font-medium">Risk Level</th>
                      <th className="pb-4 font-medium">Status</th>

                    </tr>
                  </thead>

                  <tbody>

                    {recentScans.length > 0 ? (

                      recentScans.map((scan) => {

                        const riskLevel = getRiskLevel(
                          scan.findings.map((finding) => finding.severity)
                        );

                        return (
                          <tr
                            key={scan.id}
                            className="border-b border-slate-800/70"
                          >

                            <td className="py-5 font-medium">
                              {scan.website.domain}
                            </td>

                            <td className="py-5 text-slate-400">
                              {formatDate(scan.startedAt)}
                            </td>

                            <td className="py-5 font-semibold">
                              {scan.score === null
                                ? "—"
                                : `${scan.score}/100`}
                            </td>

                            <td className="py-5">

                              <span
                                className={`rounded-full px-3 py-1 text-xs ${getRiskStyle(riskLevel)}`}
                              >
                                {riskLevel}
                              </span>

                            </td>

                            <td className="py-5">

                              <span
                                className={`inline-flex items-center gap-2 ${getStatusStyle(scan.status)}`}
                              >

                                {scan.status === "COMPLETED" ? (
                                  <CheckCircle2 size={15} />
                                ) : (
                                  <Activity size={15} />
                                )}

                                {formatStatus(scan.status)}

                              </span>

                            </td>

                          </tr>
                        );

                      })

                    ) : (

                      <tr>
                        <td
                          colSpan={5}
                          className="py-10 text-center text-sm text-slate-500"
                        >
                          No scans found. Add a website to get started.
                        </td>
                      </tr>

                    )}

                  </tbody>

                </table>

              </div>

            </div>

            {/* Recent Security Findings */}
            <div className="rounded-xl border border-slate-800 bg-[#10192B] p-6">

              <h3 className="text-lg font-semibold">
                Recent Security Findings
              </h3>

              <p className="mt-1 text-sm text-slate-400">
                Latest findings from your website scans
              </p>

              <div className="mt-5 space-y-4">

                {recentFindings.length > 0 ? (

                  recentFindings.map((finding) => (

                    <div
                      key={finding.id}
                      className="flex flex-col justify-between gap-3 rounded-lg border border-slate-800 p-4 sm:flex-row sm:items-center"
                    >

                      <div className="flex items-start gap-3">

                        <AlertTriangle className="mt-1 h-5 w-5 shrink-0 text-yellow-400" />

                        <div>

                          <h4 className="text-sm font-medium">
                            {finding.title}
                          </h4>

                          <p className="mt-1 text-xs text-slate-500">
                            {finding.scan.website.domain}
                          </p>

                        </div>

                      </div>

                      <span
                        className={`w-fit rounded-full px-3 py-1 text-xs ${getRiskStyle(
                          finding.severity === "CRITICAL" ||
                          finding.severity === "HIGH"
                            ? "High Risk"
                            : finding.severity === "MEDIUM"
                              ? "Medium Risk"
                              : "Low Risk"
                        )}`}
                      >
                        {finding.severity}
                      </span>

                    </div>

                  ))

                ) : (

                  <p className="rounded-lg border border-slate-800 p-6 text-center text-sm text-slate-500">
                    No security findings available yet.
                  </p>

                )}

              </div>

            </div>

            {/* Footer */}
            <footer className="border-t border-slate-800 pt-6 text-center text-xs text-slate-500">
              SecureScan © 2026 · Website Security Assessment Platform
            </footer>

          </div>

        </section>

      </div>

    </main>
  );
}
