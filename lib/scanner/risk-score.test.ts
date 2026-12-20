
import test from "node:test";
import assert from "node:assert/strict";

import { calculateRiskScore } from "./risk-score";

const validTLS = {
  protocol: "TLSv1.3",
  certificate: {
    trusted: true,
    hostnameValid: true,
    expired: false,
    notYetValid: false,
    valid: true,
  },
};

test("should return 100 for a clean TLS and header assessment", () => {
  const result = calculateRiskScore({
    tls: validTLS,
    httpHeaders: {
      success: true,
      headers: [
        {
          header: "Strict-Transport-Security",
          title: "HSTS",
          severity: "MEDIUM",
          status: "PRESENT",
        },
      ],
    },
  });

  assert.equal(result.score, 100);
  assert.equal(result.grade, "A");
  assert.equal(result.riskCategory, "LOW");
  assert.equal(result.status, "COMPLETE");
  assert.equal(result.summary.total, 0);
});

test("should deduct points for missing HTTP headers", () => {
  const result = calculateRiskScore({
    tls: validTLS,
    httpHeaders: {
      success: true,
      headers: [
        {
          header: "Content-Security-Policy",
          title: "CSP",
          severity: "HIGH",
          status: "MISSING",
        },
        {
          header: "Strict-Transport-Security",
          title: "HSTS",
          severity: "MEDIUM",
          status: "MISSING",
        },
        {
          header: "X-Content-Type-Options",
          title: "MIME protection",
          severity: "LOW",
          status: "MISSING",
        },
      ],
    },
  });

  assert.equal(result.score, 70);
  assert.equal(result.grade, "C");
  assert.equal(result.summary.total, 3);
});

test("should calculate the example.com assessment score as 50", () => {
  const result = calculateRiskScore({
    tls: validTLS,
    httpHeaders: {
      success: true,
      headers: [
        { header: "CSP", title: "CSP", severity: "HIGH", status: "MISSING" },
        { header: "HSTS", title: "HSTS", severity: "MEDIUM", status: "MISSING" },
        { header: "X-Content-Type-Options", title: "MIME", severity: "LOW", status: "MISSING" },
        { header: "X-Frame-Options", title: "Frame", severity: "MEDIUM", status: "MISSING" },
        { header: "Referrer-Policy", title: "Referrer", severity: "LOW", status: "MISSING" },
        { header: "Permissions-Policy", title: "Permissions", severity: "LOW", status: "MISSING" },
      ],
    },
  });

  assert.equal(result.score, 50);
  assert.equal(result.grade, "F");
  assert.equal(result.riskCategory, "HIGH");
  assert.equal(result.summary.high, 1);
  assert.equal(result.summary.medium, 2);
  assert.equal(result.summary.low, 3);
  assert.equal(result.summary.total, 6);
});

test("should deduct points for an expired certificate", () => {
  const result = calculateRiskScore({
    tls: {
      ...validTLS,
      certificate: {
        ...validTLS.certificate,
        expired: true,
        valid: false,
      },
    },
    httpHeaders: {
      success: true,
      headers: [],
    },
  });

  assert.equal(result.score, 70);
  assert.equal(result.grade, "C");
});

test("should not deduct points for unknown PQC evidence", () => {
  const result = calculateRiskScore({
    tls: validTLS,
    httpHeaders: {
      success: true,
      headers: [],
    },
  });

  assert.equal(result.score, 100);
  assert.equal(result.assessment.pqcIncluded, false);
});

test("should withhold the score when HTTP header assessment is unavailable", () => {
  const result = calculateRiskScore({
    tls: validTLS,
    httpHeaders: {
      success: false,
      error: "Header scan failed.",
    },
  });

  assert.equal(result.score, null);
  assert.equal(result.grade, "N/A");
  assert.equal(result.riskCategory, "UNKNOWN");
  assert.equal(result.status, "PARTIAL");

  assert.equal(result.assessment.httpHeadersAssessed, false);
  assert.equal(result.assessment.status, "PARTIAL");

  assert.ok(result.limitations.length > 0);
});

test("should deduct points for an untrusted certificate", () => {
  const result = calculateRiskScore({
    tls: {
      ...validTLS,
      certificate: {
        ...validTLS.certificate,
        trusted: false,
        valid: false,
      },
    },
    httpHeaders: {
      success: true,
      headers: [],
    },
  });

  assert.equal(result.score, 80);
  assert.equal(result.grade, "B");
  assert.equal(result.summary.high, 1);
});

test("should deduct points for hostname mismatch", () => {
  const result = calculateRiskScore({
    tls: {
      ...validTLS,
      certificate: {
        ...validTLS.certificate,
        hostnameValid: false,
        valid: false,
      },
    },
    httpHeaders: {
      success: true,
      headers: [],
    },
  });

  assert.equal(result.score, 75);
  assert.equal(result.grade, "C");
});

test("should deduct points for outdated TLS protocol", () => {
  const result = calculateRiskScore({
    tls: {
      ...validTLS,
      protocol: "TLSv1.0",
    },
    httpHeaders: {
      success: true,
      headers: [],
    },
  });

  assert.equal(result.score, 80);
  assert.equal(result.grade, "B");
});
