
import type { IncomingHttpHeaders } from "node:http";

import { secureFetch } from "./secure-fetch";

export type HeaderSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH";

export type HeaderFinding = {
  header: string;
  title: string;
  severity: HeaderSeverity;
  status: "PRESENT" | "MISSING" | "MISCONFIGURED";
  description: string;
  recommendation: string;
  evidence: string | null;
};

export type HTTPHeadersScanResult =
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

// Safely retrieve a response header.
function getHeader(
  headers: IncomingHttpHeaders,
  name: string
): string | null {
  const value = headers[name.toLowerCase()];

  if (typeof value === "string") {
    return value.trim();
  }

  if (Array.isArray(value)) {
    return value.join(", ").trim();
  }

  return null;
}

// Check whether a header is missing.
function missingFinding(
  header: string,
  title: string,
  severity: HeaderSeverity,
  description: string,
  recommendation: string
): HeaderFinding {
  return {
    header,
    title,
    severity,
    status: "MISSING",
    description,
    recommendation,
    evidence: null,
  };
}

export async function scanHTTPHeaders(
  input: string
): Promise<HTTPHeadersScanResult> {
  try {
    // Step 1: Fetch website using existing secure connection.
    const response = await secureFetch(input);

    if (!response.success) {
      return {
        success: false,
        error: response.error,
      };
    }

    const responseHeaders = response.headers;
    const findings: HeaderFinding[] = [];

    // 1. Content-Security-Policy
    const csp = getHeader(
      responseHeaders,
      "content-security-policy"
    );

    if (!csp) {
      findings.push(
        missingFinding(
          "Content-Security-Policy",
          "Content Security Policy Missing",
          "HIGH",
          "The website does not return a Content-Security-Policy header.",
          "Configure a restrictive Content-Security-Policy based on the resources your website actually needs."
        )
      );
    } else {
      findings.push({
        header: "Content-Security-Policy",
        title: "Content Security Policy Present",
        severity: "INFO",
        status: "PRESENT",
        description:
          "A Content-Security-Policy header was detected. Its directives require separate policy analysis.",
        recommendation:
          "Review directives such as default-src, script-src, object-src and base-uri. Avoid unsafe-inline and unsafe-eval where possible.",
        evidence: csp,
      });
    }

    // 2. Strict-Transport-Security
    const hsts = getHeader(
      responseHeaders,
      "strict-transport-security"
    );

    if (!hsts) {
      findings.push(
        missingFinding(
          "Strict-Transport-Security",
          "HTTP Strict Transport Security Missing",
          "MEDIUM",
          "The HTTPS response does not include an HSTS header.",
          "Configure Strict-Transport-Security with an appropriate max-age. Consider includeSubDomains only after verifying all subdomains support HTTPS."
        )
      );
    } else {
      const maxAgeMatch = hsts.match(/(?:^|;)\s*max-age\s*=\s*(\d+)/i);

      const maxAge = maxAgeMatch
        ? Number(maxAgeMatch[1])
        : null;

      if (maxAge === null || maxAge <= 0) {
        findings.push({
          header: "Strict-Transport-Security",
          title: "HSTS Configuration Needs Review",
          severity: "MEDIUM",
          status: "MISCONFIGURED",
          description:
            "The HSTS header is present, but its max-age directive is missing or invalid.",
          recommendation:
            "Set a positive max-age value appropriate for your deployment.",
          evidence: hsts,
        });
      } else {
        findings.push({
          header: "Strict-Transport-Security",
          title: "HTTP Strict Transport Security Present",
          severity: "INFO",
          status: "PRESENT",
          description:
            `HSTS is enabled with a max-age of ${maxAge} seconds.`,
          recommendation:
            "Review includeSubDomains and preload requirements before enabling them.",
          evidence: hsts,
        });
      }
    }

    // 3. X-Content-Type-Options
    const contentTypeOptions = getHeader(
      responseHeaders,
      "x-content-type-options"
    );

    if (!contentTypeOptions) {
      findings.push(
        missingFinding(
          "X-Content-Type-Options",
          "MIME Sniffing Protection Missing",
          "LOW",
          "The response does not include X-Content-Type-Options.",
          "Configure X-Content-Type-Options: nosniff."
        )
      );
    } else if (contentTypeOptions.toLowerCase() !== "nosniff") {
      findings.push({
        header: "X-Content-Type-Options",
        title: "MIME Sniffing Protection Misconfigured",
        severity: "LOW",
        status: "MISCONFIGURED",
        description:
          "The header is present but its value is not nosniff.",
        recommendation:
          "Use X-Content-Type-Options: nosniff.",
        evidence: contentTypeOptions,
      });
    } else {
      findings.push({
        header: "X-Content-Type-Options",
        title: "MIME Sniffing Protection Enabled",
        severity: "INFO",
        status: "PRESENT",
        description:
          "The response uses the nosniff directive.",
        recommendation:
          "Keep this header enabled.",
        evidence: contentTypeOptions,
      });
    }

    // 4. X-Frame-Options
    const frameOptions = getHeader(
      responseHeaders,
      "x-frame-options"
    );

    const normalizedFrameOptions =
      frameOptions?.toUpperCase();

    if (!frameOptions) {
      findings.push(
        missingFinding(
          "X-Frame-Options",
          "Clickjacking Protection Header Missing",
          "MEDIUM",
          "The response does not include X-Frame-Options.",
          "Configure X-Frame-Options: DENY or SAMEORIGIN, or use an appropriate CSP frame-ancestors directive."
        )
      );
    } else if (
      normalizedFrameOptions !== "DENY" &&
      normalizedFrameOptions !== "SAMEORIGIN"
    ) {
      findings.push({
        header: "X-Frame-Options",
        title: "X-Frame-Options Configuration Needs Review",
        severity: "MEDIUM",
        status: "MISCONFIGURED",
        description:
          "The X-Frame-Options value is not a recognized DENY or SAMEORIGIN value.",
        recommendation:
          "Use DENY or SAMEORIGIN. For more flexible control, configure CSP frame-ancestors.",
        evidence: frameOptions,
      });
    } else {
      findings.push({
        header: "X-Frame-Options",
        title: "Clickjacking Protection Header Present",
        severity: "INFO",
        status: "PRESENT",
        description:
          `The response uses ${normalizedFrameOptions}.`,
        recommendation:
          "Keep the framing policy aligned with your application requirements.",
        evidence: frameOptions,
      });
    }

    // 5. Referrer-Policy
    const referrerPolicy = getHeader(
      responseHeaders,
      "referrer-policy"
    );

    const validReferrerPolicies = [
      "no-referrer",
      "no-referrer-when-downgrade",
      "origin",
      "origin-when-cross-origin",
      "same-origin",
      "strict-origin",
      "strict-origin-when-cross-origin",
      "unsafe-url",
    ];

    if (!referrerPolicy) {
      findings.push(
        missingFinding(
          "Referrer-Policy",
          "Referrer Policy Missing",
          "LOW",
          "The response does not specify a Referrer-Policy.",
          "Consider using strict-origin-when-cross-origin or no-referrer depending on your application requirements."
        )
      );
    } else {
      const policies = referrerPolicy
        .split(",")
        .map((value) => value.trim().toLowerCase());

      const effectivePolicy = policies[policies.length - 1];

      if (!validReferrerPolicies.includes(effectivePolicy)) {
        findings.push({
          header: "Referrer-Policy",
          title: "Referrer Policy Value Needs Review",
          severity: "LOW",
          status: "MISCONFIGURED",
          description:
            "The final Referrer-Policy value is not a recognized policy.",
          recommendation:
            "Use a recognized Referrer-Policy value such as strict-origin-when-cross-origin.",
          evidence: referrerPolicy,
        });
      } else {
        findings.push({
          header: "Referrer-Policy",
          title: "Referrer Policy Present",
          severity: "INFO",
          status: "PRESENT",
          description:
            `The response specifies ${effectivePolicy}.`,
          recommendation:
            "Review the selected policy to ensure it does not expose unnecessary URL information.",
          evidence: referrerPolicy,
        });
      }
    }

    // 6. Permissions-Policy
    const permissionsPolicy = getHeader(
      responseHeaders,
      "permissions-policy"
    );

    if (!permissionsPolicy) {
      findings.push(
        missingFinding(
          "Permissions-Policy",
          "Permissions Policy Missing",
          "LOW",
          "The response does not include Permissions-Policy.",
          "Define appropriate restrictions for browser features such as camera, microphone and geolocation where they are not required."
        )
      );
    } else {
      findings.push({
        header: "Permissions-Policy",
        title: "Permissions Policy Present",
        severity: "INFO",
        status: "PRESENT",
        description:
          "A Permissions-Policy header was detected.",
        recommendation:
          "Review its directives to ensure unnecessary browser capabilities are restricted.",
        evidence: permissionsPolicy,
      });
    }

    // Step 3: Calculate summary.
    const present = findings.filter(
      (finding) => finding.status === "PRESENT"
    ).length;

    const missing = findings.filter(
      (finding) => finding.status === "MISSING"
    ).length;

    const misconfigured = findings.filter(
      (finding) => finding.status === "MISCONFIGURED"
    ).length;

    // Step 4: Return structured scan results.
    return {
      success: true,
      hostname: new URL(response.url).hostname,
      httpStatus: response.statusCode,
      connectedIp: response.connectedIp,
      redirects: response.redirects,
      headers: findings,
      summary: {
        total: findings.length,
        present,
        missing,
        misconfigured,
      },
    };
  } catch (error) {
    console.error("HTTP headers scanner error:", error);

    return {
      success: false,
      error:
        error instanceof Error
          ? error.message
          : "Unable to analyze HTTP security headers.",
    };
  }
}
