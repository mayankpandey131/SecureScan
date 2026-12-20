
"use client";

import { useState, type FormEvent } from "react";
import { generateSecurityReport } from "@/lib/pdf/generate-security-report";
import type { RiskScoreResult } from "@/lib/scanner/risk-score";

// TLS scanner response
type TLSResult = {
  success: true;
  hostname: string;
  connectedIp: string;
  protocol: string;
  cipher: string;
  publicKeyAlgorithm?: string;
  certificate: {
    subject: string;
    issuer: string;
    validFrom: string | null;
    validTo: string | null;
    daysUntilExpiry: number | null;
    fingerprint256: string | null;
    hostnameValid: boolean;
    trusted: boolean;
    expired: boolean;
    notYetValid: boolean;
    valid: boolean;
    authorizationError: string | null;
  };
};

// HTTP header scanner response
type HeaderSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH";

type HeaderFinding = {
  header: string;
  title: string;
  severity: HeaderSeverity;
  status: "PRESENT" | "MISSING" | "MISCONFIGURED";
  description: string;
  recommendation: string;
  evidence: string | null;
};

type HTTPHeadersResult =
  | {
      success: true;
      hostname: string;
      httpStatus: number;
      connectedIp: string;
      redirects: number;
      headers: HeaderFinding[];
      summary: {
        total: number;
        present: number;
        missing: number;
        misconfigured: number;
      };
    }
  | {
      success: false;
      error: string;
    };

// Post-Quantum Cryptography scanner response
type PQCResult = {
  status: "DETECTED" | "NOT_DETECTED" | "UNKNOWN";
  protocol: string;
  certificateAlgorithm: string;
  certificateAssessment: "POST_QUANTUM" | "CLASSICAL" | "UNKNOWN";
  keyExchangeEvidence: {
    available: boolean;
    algorithm: string | null;
    assessment: "POST_QUANTUM" | "CLASSICAL" | "UNKNOWN";
  };
  explanation: string[];
};

// Combined scan response
type CombinedScanResult = {
  website: string;
  url: string;
  tls: TLSResult;
  httpHeaders: HTTPHeadersResult;
  pqc: PQCResult;
  riskScore: RiskScoreResult;
  assessment: {
    tlsCompleted: boolean;
    httpHeadersCompleted: boolean;
    pqcCompleted: boolean;
    riskScoreCompleted: boolean;
  };
};

type APIResponse =
  | {
      success: true;
      message?: string;
      data: CombinedScanResult;
    }
  | {
      success: false;
      message?: string;
    };

// Status badge
function StatusBadge({
  value,
  successText,
  failureText,
}: {
  value: boolean;
  successText: string;
  failureText: string;
}) {
  return (
    <span
      className={`rounded-full border px-3 py-1 text-xs font-semibold ${
        value
          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
          : "border-red-500/30 bg-red-500/10 text-red-400"
      }`}
    >
      {value ? successText : failureText}
    </span>
  );
}

// Severity badge
function SeverityBadge({ severity }: { severity: HeaderSeverity }) {
  const styles: Record<HeaderSeverity, string> = {
    INFO: "border-blue-500/30 bg-blue-500/10 text-blue-400",
    LOW: "border-slate-500/30 bg-slate-500/10 text-slate-300",
    MEDIUM: "border-amber-500/30 bg-amber-500/10 text-amber-400",
    HIGH: "border-red-500/30 bg-red-500/10 text-red-400",
  };

  return (
    <span
      className={`rounded-full border px-3 py-1 text-xs font-semibold ${styles[severity]}`}
    >
      {severity}
    </span>
  );
}

// Finding status badge
function FindingStatusBadge({
  status,
}: {
  status: HeaderFinding["status"];
}) {
  const styles = {
    PRESENT:
      "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
    MISSING:
      "border-red-500/30 bg-red-500/10 text-red-400",
    MISCONFIGURED:
      "border-amber-500/30 bg-amber-500/10 text-amber-400",
  };

  return (
    <span
      className={`rounded-full border px-3 py-1 text-xs font-semibold ${styles[status]}`}
    >
      {status}
    </span>
  );
}

// Format certificate dates
function formatDate(value: string | null): string {
  if (!value) return "Unavailable";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) return "Unavailable";

  return date.toLocaleDateString("en-IN", {
    day: "2-digit",
    month: "long",
    year: "numeric",
  });
}

export default function ScannerForm() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [scanResult, setScanResult] =
    useState<CombinedScanResult | null>(null);

  function validateURL(input: string): string | null {
    try {
      const parsedURL = new URL(
        input.includes("://") ? input : `https://${input}`
      );

      if (!["https:", "http:"].includes(parsedURL.protocol)) {
        return "Only HTTP and HTTPS websites are supported.";
      }

      if (!parsedURL.hostname || !parsedURL.hostname.includes(".")) {
        return "Please enter a valid website domain.";
      }

      if (parsedURL.username || parsedURL.password) {
        return "URLs containing credentials are not allowed.";
      }

      if (
        parsedURL.hostname === "localhost" ||
        parsedURL.hostname.endsWith(".localhost") ||
        parsedURL.hostname.endsWith(".local") ||
        parsedURL.hostname.endsWith(".internal")
      ) {
        return "Local and internal websites cannot be scanned.";
      }

      if (
        parsedURL.port &&
        parsedURL.port !== "443" &&
        parsedURL.port !== "80"
      ) {
        return "Only standard HTTP and HTTPS ports are supported.";
      }

      return null;
    } catch {
      return "Please enter a valid website URL.";
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    setError("");
    setMessage("");
    setScanResult(null);

    const trimmedURL = url.trim();

    if (!trimmedURL) {
      setError("Please enter a website URL.");
      return;
    }

    const validationError = validateURL(trimmedURL);

    if (validationError) {
      setError(validationError);
      return;
    }

    const normalizedURL = trimmedURL.includes("://")
      ? trimmedURL
      : `https://${trimmedURL}`;

    try {
      setLoading(true);

      const response = await fetch("/api/scan", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          url: normalizedURL,
        }),
      });

      const contentType = response.headers.get("content-type");

      if (!contentType?.includes("application/json")) {
        throw new Error(
          "Scanner API returned an invalid response. Please try again."
        );
      }

      const data = (await response.json()) as APIResponse;

      if (!response.ok || !data.success) {
        throw new Error(
          data.message || "Unable to scan this website."
        );
      }

      if (!data.data.tls || data.data.tls.success !== true) {
        throw new Error("TLS analysis result is missing.");
      }

      setScanResult(data.data);

      if (data.data.httpHeaders.success) {
        setMessage(
          data.message || "Website security assessment completed successfully."
        );
      } else {
        setMessage(
          "TLS analysis completed. HTTP security headers analysis could not be completed."
        );
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Something went wrong. Please try again."
      );
    } finally {
      setLoading(false);
    }
  }

  const tls = scanResult?.tls;
  const certificate = tls?.certificate;

  const headersResult = scanResult?.httpHeaders;
  const headersAvailable = headersResult?.success === true;
  const pqc = scanResult?.pqc;
  const riskScore = scanResult?.riskScore;

  // The score can be null when the backend cannot calculate a reliable score.
  const scoreValue =
    typeof riskScore?.score === "number" ? riskScore.score : null;

  function handleDownloadPDF() {
    if (!scanResult) return;

    try {
      generateSecurityReport({
        website: scanResult.website,
        url: scanResult.url,
        tls: {
          protocol: scanResult.tls.protocol,
          cipher: scanResult.tls.cipher,
          connectedIp: scanResult.tls.connectedIp,
          publicKeyAlgorithm: scanResult.tls.publicKeyAlgorithm,
          certificate: scanResult.tls.certificate,
        },
        httpHeaders: scanResult.httpHeaders,
        pqc: scanResult.pqc,
        riskScore: scanResult.riskScore,
      });
    } catch (downloadError) {
      console.error("PDF generation failed:", downloadError);
      setError("Unable to generate the PDF report. Please try again.");
    }
  }

  return (
    <div className="w-full max-w-3xl">
      {/* Scanner Form */}
      <form
        onSubmit={handleSubmit}
        className="flex flex-col gap-3 rounded-2xl border border-slate-700 bg-slate-900 p-3 sm:flex-row"
      >
        <input
          type="text"
          value={url}
          onChange={(event) => {
            setUrl(event.target.value);
            setError("");
            setMessage("");
            setScanResult(null);
          }}
          placeholder="https://example.com"
          aria-label="Website URL"
          aria-invalid={Boolean(error)}
          disabled={loading}
          className="min-w-0 flex-1 rounded-lg bg-slate-800 px-5 py-4 text-white outline-none placeholder:text-slate-500 focus:ring-2 focus:ring-emerald-500 disabled:opacity-60"
        />

        <button
          type="submit"
          disabled={loading}
          className="rounded-lg bg-emerald-500 px-7 py-4 font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {loading ? "Analyzing..." : "Scan Website"}
        </button>
      </form>

      {/* Loading State */}
      {loading && (
        <div className="mt-4 rounded-xl border border-slate-700 bg-slate-900 p-5 text-center">
          <div className="mx-auto mb-3 h-7 w-7 animate-spin rounded-full border-2 border-slate-600 border-t-emerald-400" />

          <p className="text-sm font-medium text-emerald-400">
            Analyzing website security configuration...
          </p>

          <p className="mt-1 text-xs text-slate-500">
            Checking TLS certificate, HTTP security headers, and PQC signals.
          </p>
        </div>
      )}

      {/* Error Message */}
      {error && (
        <p
          role="alert"
          className="mt-3 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-400"
        >
          {error}
        </p>
      )}

      {/* Success Message */}
      {message && (
        <p
          role="status"
          className="mt-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-400"
        >
          {message}
        </p>
      )}

      {/* Combined Security Report */}
      {scanResult && tls && certificate && (
        <section
          aria-label="Website security report"
          className="mt-6 space-y-5 text-left"
        >
          {/* Report Header */}
          <div className="rounded-2xl border border-slate-700 bg-slate-900 p-6">
            <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
              <div>
                <p className="text-xs font-semibold uppercase tracking-widest text-emerald-400">
                  Security Assessment
                </p>

                <h2 className="mt-2 text-2xl font-bold text-white">
                  Website Security Report
                </h2>

                <p className="mt-1 break-all text-sm text-slate-400">
                  {scanResult.website}
                </p>
              </div>

              <StatusBadge
                value={certificate.valid}
                successText="Certificate Valid"
                failureText="Certificate Issues"
              />
            </div>

            <div className="mt-5 flex flex-col gap-3 border-t border-slate-700 pt-5 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-sm text-slate-400">
                Download the complete TLS, HTTP headers, and PQC assessment.
              </p>

              <button
                type="button"
                onClick={handleDownloadPDF}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500 px-5 py-3 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 focus:outline-none focus:ring-2 focus:ring-emerald-400 focus:ring-offset-2 focus:ring-offset-slate-900"
              >
                <svg
                  aria-hidden="true"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  className="h-5 w-5"
                >
                  <path strokeLinecap="round" strokeLinejoin="round" d="M12 3v12m0 0 4-4m-4 4-4-4M4 17v3h16v-3" />
                </svg>
                Download PDF Report
              </button>
            </div>
          </div>

          {/* Overall Security Risk Score */}
          <div className="rounded-2xl border border-slate-700 bg-slate-900 p-6">
            <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
              <div>
                <p className="text-xs font-semibold uppercase tracking-widest text-emerald-400">
                  Risk Assessment
                </p>
                <h3 className="mt-2 text-xl font-bold text-white">
                  {riskScore?.status === "PARTIAL"
                    ? "Partial Security Assessment"
                    : "Overall Security Score"}
                </h3>
                <p className="mt-1 text-sm text-slate-400">
                  {riskScore?.status === "PARTIAL"
                    ? "TLS checks completed, but HTTP security headers could not be assessed. No overall score is issued."
                    : "Preliminary score based on the TLS and HTTP configuration checks completed."}
                </p>
              </div>

              <div className="flex items-center gap-4">
                <div className="text-right">
                  <p className="text-3xl font-bold text-white">
                    {scoreValue !== null ? scoreValue : "N/A"}
                    <span className="text-base font-medium text-slate-400">
                      {scoreValue !== null ? " / 100" : ""}
                    </span>
                  </p>
                  <p className="text-sm text-slate-400">
                    {scoreValue !== null
                      ? riskScore?.rating
                      : riskScore?.status === "PARTIAL"
                        ? "Partial assessment — score withheld"
                        : "Assessment unavailable"}
                  </p>
                </div>

                <div
                  className={`flex h-16 w-16 items-center justify-center rounded-full border-4 text-2xl font-extrabold ${
                    scoreValue === null
                      ? "border-slate-600 text-slate-400"
                      : riskScore?.grade === "A" || riskScore?.grade === "B"
                        ? "border-emerald-500 text-emerald-400"
                        : riskScore?.grade === "C"
                          ? "border-amber-500 text-amber-400"
                          : "border-red-500 text-red-400"
                  }`}
                >
                  {scoreValue !== null ? riskScore?.grade : "—"}
                </div>
              </div>
            </div>

            {/* Score Progress Bar */}
            <div className="mt-5 h-3 overflow-hidden rounded-full bg-slate-800">
              {scoreValue !== null && (
                <div
                  className={`h-full rounded-full transition-all ${
                    scoreValue >= 80
                      ? "bg-emerald-500"
                      : scoreValue >= 60
                        ? "bg-amber-500"
                        : "bg-red-500"
                  }`}
                  style={{
                    width: `${Math.max(0, Math.min(100, scoreValue))}%`,
                  }}
                  role="progressbar"
                  aria-valuenow={scoreValue}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-label="Overall security score"
                />
              )}
            </div>

            {/* Finding Summary */}
            <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
              {([
                ["Critical", riskScore?.summary.critical ?? 0, "text-red-400"],
                ["High", riskScore?.summary.high ?? 0, "text-red-400"],
                ["Medium", riskScore?.summary.medium ?? 0, "text-amber-400"],
                ["Low", riskScore?.summary.low ?? 0, "text-slate-300"],
              ] as const).map(([label, count, color]) => (
                <div
                  key={label}
                  className="rounded-xl border border-slate-700 bg-slate-800/70 p-4"
                >
                  <p className="text-xs text-slate-400">{label} findings</p>
                  <p className={`mt-2 text-2xl font-bold ${color}`}>{count}</p>
                </div>
              ))}
            </div>

            {/* Score Deductions */}
            <div className="mt-5">
              <div className="flex items-center justify-between gap-3">
                <h4 className="font-semibold text-white">
                  {riskScore?.status === "PARTIAL"
                    ? "Observed TLS findings (not an overall score)"
                    : "Score deductions"}
                </h4>
                <span className="text-xs text-slate-400">
                  {riskScore?.deductions.length ?? 0} contributing findings
                </span>
              </div>

              {(riskScore?.deductions.length ?? 0) > 0 ? (
                <div className="mt-3 space-y-2">
                  {riskScore?.deductions.map((item, index) => (
                    <div
                      key={`${item.source}-${index}`}
                      className="flex flex-col justify-between gap-1 rounded-lg border border-slate-700 bg-slate-800/60 p-3 sm:flex-row sm:items-center"
                    >
                      <div>
                        <p className="text-sm font-medium text-slate-200">
                          {item.reason}
                        </p>
                        <p className="text-xs text-slate-500">
                          {item.source} · {item.severity}
                        </p>
                      </div>
                      <span className="text-sm font-semibold text-red-400">
                        −{item.points} points
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="mt-3 text-sm text-slate-400">
                  {riskScore?.status === "PARTIAL"
                    ? "No TLS findings were recorded. HTTP checks remain incomplete, so no overall score is available."
                    : "No score deductions were recorded in the completed checks."}
                </p>
              )}
            </div>

            {/* Assessment Limitations */}
            {(riskScore?.limitations.length ?? 0) > 0 && (
              <div className="mt-5 rounded-lg border border-amber-500/20 bg-amber-500/5 p-4">
                <p className="text-xs font-semibold uppercase tracking-wide text-amber-400">
                  Assessment limitations
                </p>
                <ul className="mt-2 list-disc space-y-1 pl-5 text-xs leading-5 text-slate-300">
                  {riskScore?.limitations.map((item, index) => (
                    <li key={`${index}-${item}`}>{item}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* TLS Report */}
          <div className="space-y-5">
            <div className="rounded-2xl border border-slate-700 bg-slate-900 p-6">
              <div className="flex items-center justify-between gap-3">
                <h3 className="text-xl font-bold text-white">
                  01. TLS Security Report
                </h3>

                <StatusBadge
                  value={scanResult.assessment.tlsCompleted}
                  successText="Completed"
                  failureText="Failed"
                />
              </div>

              {/* TLS Overview */}
              <div className="mt-5 grid gap-4 sm:grid-cols-2">
                <div className="rounded-xl border border-slate-700 bg-slate-800/70 p-5">
                  <p className="text-sm text-slate-400">
                    TLS Protocol
                  </p>

                  <p className="mt-2 text-2xl font-bold text-emerald-400">
                    {tls.protocol}
                  </p>
                </div>

                <div className="rounded-xl border border-slate-700 bg-slate-800/70 p-5">
                  <p className="text-sm text-slate-400">
                    Certificate Expiry
                  </p>

                  <p className="mt-2 text-2xl font-bold text-white">
                    {certificate.daysUntilExpiry !== null
                      ? `${certificate.daysUntilExpiry} days`
                      : "Unknown"}
                  </p>
                </div>
              </div>

              {/* Encryption Details */}
              <div className="mt-5">
                <h4 className="font-semibold text-white">
                  Encryption Details
                </h4>

                <div className="mt-4 space-y-4">
                  <div>
                    <p className="text-xs text-slate-500">
                      Negotiated Cipher Suite
                    </p>

                    <p className="mt-1 break-all text-sm text-slate-200">
                      {tls.cipher}
                    </p>
                  </div>

                  <div>
                    <p className="text-xs text-slate-500">
                      Connected IP Address
                    </p>

                    <p className="mt-1 text-sm text-slate-200">
                      {tls.connectedIp}
                    </p>
                  </div>
                </div>
              </div>
            </div>

            {/* Certificate Information */}
            <div className="rounded-2xl border border-slate-700 bg-slate-900 p-6">
              <h3 className="text-lg font-semibold text-white">
                Certificate Information
              </h3>

              <div className="mt-5 space-y-4">
                <div>
                  <p className="text-xs text-slate-500">
                    Certificate Subject
                  </p>

                  <p className="mt-1 break-words text-sm text-slate-200">
                    {certificate.subject}
                  </p>
                </div>

                <div>
                  <p className="text-xs text-slate-500">
                    Certificate Issuer
                  </p>

                  <p className="mt-1 break-words text-sm text-slate-200">
                    {certificate.issuer}
                  </p>
                </div>

                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <p className="text-xs text-slate-500">
                      Valid From
                    </p>

                    <p className="mt-1 text-sm text-slate-200">
                      {formatDate(certificate.validFrom)}
                    </p>
                  </div>

                  <div>
                    <p className="text-xs text-slate-500">
                      Valid Until
                    </p>

                    <p className="mt-1 text-sm text-slate-200">
                      {formatDate(certificate.validTo)}
                    </p>
                  </div>
                </div>

                <div>
                  <p className="text-xs text-slate-500">
                    SHA-256 Fingerprint
                  </p>

                  <p className="mt-1 break-all font-mono text-xs text-slate-300">
                    {certificate.fingerprint256 || "Unavailable"}
                  </p>
                </div>
              </div>
            </div>

            {/* Certificate Validation */}
            <div className="rounded-2xl border border-slate-700 bg-slate-900 p-6">
              <h3 className="text-lg font-semibold text-white">
                Certificate Validation
              </h3>

              <div className="mt-5 space-y-4">
                <div className="flex items-center justify-between gap-3">
                  <span className="text-sm text-slate-300">
                    Certificate Trust
                  </span>

                  <StatusBadge
                    value={certificate.trusted}
                    successText="Trusted"
                    failureText="Not Trusted"
                  />
                </div>

                <div className="flex items-center justify-between gap-3">
                  <span className="text-sm text-slate-300">
                    Hostname Matching
                  </span>

                  <StatusBadge
                    value={certificate.hostnameValid}
                    successText="Matched"
                    failureText="Mismatch"
                  />
                </div>

                <div className="flex items-center justify-between gap-3">
                  <span className="text-sm text-slate-300">
                    Expiry Check
                  </span>

                  <StatusBadge
                    value={!certificate.expired}
                    successText="Not Expired"
                    failureText="Expired"
                  />
                </div>

                <div className="flex items-center justify-between gap-3">
                  <span className="text-sm text-slate-300">
                    Validity Start Date
                  </span>

                  <StatusBadge
                    value={!certificate.notYetValid}
                    successText="Valid"
                    failureText="Not Yet Valid"
                  />
                </div>
              </div>

              {certificate.authorizationError && (
                <div className="mt-5 rounded-lg border border-amber-500/30 bg-amber-500/10 p-4">
                  <p className="text-xs font-semibold text-amber-400">
                    Certificate Authorization Information
                  </p>

                  <p className="mt-2 break-words text-sm text-amber-200">
                    {certificate.authorizationError}
                  </p>
                </div>
              )}
            </div>
          </div>

          {/* Post-Quantum Cryptography Report */}
          {pqc && (
            <div className="rounded-2xl border border-slate-700 bg-slate-900 p-6">
              <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                <div>
                  <p className="text-xs font-semibold uppercase tracking-widest text-emerald-400">
                    Cryptographic Readiness
                  </p>
                  <h3 className="mt-2 text-xl font-bold text-white">
                    02. PQC Readiness Signals
                  </h3>
                  <p className="mt-1 text-sm text-slate-400">
                    Preliminary signals related to post-quantum cryptography.
                  </p>
                </div>
                <span
                  className={`w-fit rounded-full border px-3 py-1 text-xs font-semibold ${
                    pqc.status === "DETECTED"
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                      : pqc.status === "NOT_DETECTED"
                        ? "border-red-500/30 bg-red-500/10 text-red-400"
                        : "border-amber-500/30 bg-amber-500/10 text-amber-400"
                  }`}
                >
                  {pqc.status.replaceAll("_", " ")}
                </span>
              </div>

              <div className="mt-6 grid gap-4 sm:grid-cols-2">
                <div className="rounded-xl border border-slate-700 bg-slate-800/70 p-5">
                  <p className="text-sm text-slate-400">TLS Protocol</p>
                  <p className="mt-2 text-lg font-semibold text-white">{pqc.protocol}</p>
                </div>
                <div className="rounded-xl border border-slate-700 bg-slate-800/70 p-5">
                  <p className="text-sm text-slate-400">Certificate Public-Key Algorithm</p>
                  <p className="mt-2 break-all text-lg font-semibold text-white">{pqc.certificateAlgorithm}</p>
                </div>
                <div className="rounded-xl border border-slate-700 bg-slate-800/70 p-5">
                  <p className="text-sm text-slate-400">Certificate Algorithm Assessment</p>
                  <p className={`mt-2 text-lg font-semibold ${
                    pqc.certificateAssessment === "POST_QUANTUM"
                      ? "text-emerald-400"
                      : pqc.certificateAssessment === "CLASSICAL"
                        ? "text-amber-400"
                        : "text-slate-300"
                  }`}>
                    {pqc.certificateAssessment.replaceAll("_", " ")}
                  </p>
                </div>
                <div className="rounded-xl border border-slate-700 bg-slate-800/70 p-5">
                  <p className="text-sm text-slate-400">Key-Exchange Evidence</p>
                  <p className="mt-2 text-lg font-semibold text-amber-400">
                    {pqc.keyExchangeEvidence.available
                      ? pqc.keyExchangeEvidence.assessment.replaceAll("_", " ")
                      : "Unavailable"}
                  </p>
                  <p className="mt-1 break-all text-xs text-slate-500">
                    {pqc.keyExchangeEvidence.algorithm ??
                      "Exact negotiated group not exposed by the current scanner."}
                  </p>
                </div>
              </div>

              <div
                className={`mt-5 rounded-xl border p-4 ${
                  pqc.status === "DETECTED"
                    ? "border-emerald-500/20 bg-emerald-500/5"
                    : "border-amber-500/20 bg-amber-500/5"
                }`}
              >
                <p
                  className={`text-sm font-semibold ${
                    pqc.status === "DETECTED"
                      ? "text-emerald-400"
                      : "text-amber-400"
                  }`}
                >
                  {pqc.status === "DETECTED"
                    ? "PQC Key Exchange Detected"
                    : pqc.status === "NOT_DETECTED"
                      ? "Classical Key Exchange Detected"
                      : "Assessment Limitation"}
                </p>

                <p className="mt-2 text-sm leading-6 text-slate-300">
                  {pqc.status === "DETECTED"
                    ? `The scanner successfully observed the hybrid post-quantum key-exchange group ${pqc.keyExchangeEvidence.algorithm}. This confirms hybrid PQC key-exchange negotiation for the tested connection. The certificate algorithm (${pqc.certificateAlgorithm}) is assessed separately and remains ${pqc.certificateAssessment.replaceAll("_", " ")}.`
                    : pqc.status === "NOT_DETECTED"
                      ? `The scanner observed the classical key-exchange group ${pqc.keyExchangeEvidence.algorithm}. No hybrid post-quantum key exchange was negotiated during this scan.`
                      : "The scanner could not reliably identify the negotiated TLS key-exchange group. Therefore, PQC status remains UNKNOWN rather than making an unsupported claim about post-quantum protection."}
                </p>
              </div>

              {pqc.explanation.length > 0 && (
                <div className="mt-5">
                  <h4 className="font-semibold text-white">Analysis Details</h4>
                  <ul className="mt-3 list-disc space-y-2 pl-5 text-sm leading-6 text-slate-300">
                    {pqc.explanation.map((item, index) => (
                      <li key={`${index}-${item}`}>{item}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {/* HTTP Security Headers Report */}
          <div className="space-y-5">
            <div className="rounded-2xl border border-slate-700 bg-slate-900 p-6">
              <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                <div>
                  <p className="text-xs font-semibold uppercase tracking-widest text-emerald-400">
                    Configuration Analysis
                  </p>

                  <h3 className="mt-2 text-xl font-bold text-white">
                    03. HTTP Security Headers
                  </h3>

                  <p className="mt-1 text-sm text-slate-400">
                    Analysis of selected HTTP response security headers.
                  </p>
                </div>

                <StatusBadge
                  value={headersAvailable}
                  successText="Completed"
                  failureText="Unavailable"
                />
              </div>

              {headersAvailable ? (
                <>
                  {/* Summary Cards */}
                  <div className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
                    <div className="rounded-xl border border-slate-700 bg-slate-800/70 p-4">
                      <p className="text-xs text-slate-400">
                        Total Checked
                      </p>

                      <p className="mt-2 text-2xl font-bold text-white">
                        {headersResult.summary.total}
                      </p>
                    </div>

                    <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-4">
                      <p className="text-xs text-slate-400">
                        Present
                      </p>

                      <p className="mt-2 text-2xl font-bold text-emerald-400">
                        {headersResult.summary.present}
                      </p>
                    </div>

                    <div className="rounded-xl border border-red-500/20 bg-red-500/5 p-4">
                      <p className="text-xs text-slate-400">
                        Missing
                      </p>

                      <p className="mt-2 text-2xl font-bold text-red-400">
                        {headersResult.summary.missing}
                      </p>
                    </div>

                    <div className="rounded-xl border border-amber-500/20 bg-amber-500/5 p-4">
                      <p className="text-xs text-slate-400">
                        Misconfigured
                      </p>

                      <p className="mt-2 text-2xl font-bold text-amber-400">
                        {headersResult.summary.misconfigured}
                      </p>
                    </div>
                  </div>

                  {/* HTTP Information */}
                  <div className="mt-5 flex flex-wrap gap-4 text-xs text-slate-400">
                    <span>
                      HTTP Status:{" "}
                      <strong className="text-slate-200">
                        {headersResult.httpStatus}
                      </strong>
                    </span>

                    <span>
                      Redirects:{" "}
                      <strong className="text-slate-200">
                        {headersResult.redirects}
                      </strong>
                    </span>
                  </div>
                </>
              ) : headersResult && headersResult.success === false ? (
                <p className="mt-5 rounded-lg border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-300">
                  {headersResult.error}
                </p>
              ) : (
                <p className="mt-5 rounded-lg border border-slate-700 bg-slate-800/70 p-4 text-sm text-slate-300">
                  HTTP security headers analysis is not available for this scan.
                </p>
              )}
            </div>

            {/* Individual Header Findings */}
            {headersAvailable && (
              <div className="space-y-4">
                <h3 className="text-lg font-semibold text-white">
                  Header Analysis & Recommendations
                </h3>

                {headersResult.headers.map((finding) => (
                  <div
                    key={finding.header}
                    className="rounded-xl border border-slate-700 bg-slate-900 p-5"
                  >
                    <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-start">
                      <div className="min-w-0">
                        <h4 className="font-semibold text-white">
                          {finding.title}
                        </h4>

                        <p className="mt-1 break-all font-mono text-xs text-slate-500">
                          {finding.header}
                        </p>
                      </div>

                      <div className="flex shrink-0 flex-wrap gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <FindingStatusBadge status={finding.status} />
                      </div>
                    </div>

                    <p className="mt-4 text-sm leading-6 text-slate-300">
                      {finding.description}
                    </p>

                    <div className="mt-4 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-4">
                      <p className="text-xs font-semibold uppercase tracking-wide text-emerald-400">
                        Recommendation
                      </p>

                      <p className="mt-2 text-sm leading-6 text-slate-300">
                        {finding.recommendation}
                      </p>
                    </div>

                    {finding.evidence && (
                      <div className="mt-4">
                        <p className="text-xs font-semibold text-slate-500">
                          Observed Evidence
                        </p>

                        <p className="mt-2 break-all rounded-lg bg-slate-800 p-3 font-mono text-xs text-slate-300">
                          {finding.evidence}
                        </p>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Report Disclaimer */}
          <div className="rounded-xl border border-slate-700 bg-slate-900 p-4">
            <p className="text-xs leading-6 text-slate-400">
              This report reflects the TLS, selected HTTP security
              header configurations, and PQC-related signals observed
              during this scan. Missing headers indicate configuration
              gaps and do not automatically establish an exploitable
              vulnerability. A DETECTED PQC result means a recognized
              hybrid post-quantum key-exchange group was negotiated for
              the tested connection; it does not mean the certificate
              itself uses a post-quantum algorithm. UNKNOWN means the
              scanner could not verify sufficient key-exchange evidence.
              This is a limited public configuration assessment and
              does not certify the complete security of the website.
            </p>
          </div>
        </section>
      )}
    </div>
  );
}
