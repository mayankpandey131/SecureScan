
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  scanPQCWithProbe,
  HYBRID_GROUPS,
  type PQCProbe,
  type ProbeResult,
} from "./pqc-scanner";

import type { TLSScanResult } from "./tls-scanner";

const mockTLSResult: TLSScanResult = {
  success: true,
  hostname: "google.com",
  connectedIp: "142.250.183.14",
  protocol: "TLSv1.3",
  cipher: "TLS_AES_256_GCM_SHA384",
  keyExchange: null,
  publicKeyAlgorithm: "ec",
  certificate: {
    subject: "*.google.com",
    issuer: "Google Trust Services",
    validFrom: "2026-11-30T00:00:00.000Z",
    validTo: "2027-02-22T00:00:00.000Z",
    daysUntilExpiry: 60,
    fingerprint256: "test-fingerprint",
    hostnameValid: true,
    trusted: true,
    expired: false,
    notYetValid: false,
    valid: true,
    authorizationError: null,
  },
};

function createProbe(
  result: ProbeResult
): PQCProbe {
  return async () => result;
}

describe("PQC Scanner", () => {
  it("returns a valid PQC assessment structure", async () => {
    const result = await scanPQCWithProbe(
      mockTLSResult,
      createProbe({
        success: false,
        output: "",
        error: "Unsupported group",
        negotiatedGroup: null,
      })
    );

    assert.ok(
      ["DETECTED", "NOT_DETECTED", "UNKNOWN"].includes(
        result.status
      )
    );

    assert.equal(result.protocol, "TLSv1.3");
    assert.equal(result.certificateAlgorithm, "ec");
    assert.equal(result.certificateAssessment, "CLASSICAL");
    assert.ok(Array.isArray(result.explanation));
    assert.ok(result.probe);
  });

  it("classifies a classical certificate algorithm", async () => {
    const result = await scanPQCWithProbe(
      mockTLSResult,
      createProbe({
        success: false,
        output: "",
        error: "Probe unavailable",
        negotiatedGroup: null,
      })
    );

    assert.equal(
      result.certificateAssessment,
      "CLASSICAL"
    );
  });

  it("detects a successfully negotiated hybrid PQC group", async () => {
    const hybridProbe: PQCProbe = async (
      _hostname,
      _connectedIp,
      group
    ) => {
      if (group === HYBRID_GROUPS[0]) {
        return {
          success: true,
          output:
            "Negotiated TLS1.3 group: X25519MLKEM768",
          error: null,
          negotiatedGroup: "X25519MLKEM768",
        };
      }

      return {
        success: false,
        output: "",
        error: "Unsupported group",
        negotiatedGroup: null,
      };
    };

    const result = await scanPQCWithProbe(
      mockTLSResult,
      hybridProbe
    );

    assert.equal(result.status, "DETECTED");

    assert.equal(
      result.keyExchangeEvidence.available,
      true
    );

    assert.equal(
      result.keyExchangeEvidence.algorithm,
      "X25519MLKEM768"
    );

    assert.equal(
      result.keyExchangeEvidence.assessment,
      "POST_QUANTUM"
    );

    assert.equal(result.probe.successful, true);
  });

  it("does not detect PQC when the probe fails", async () => {
    const result = await scanPQCWithProbe(
      mockTLSResult,
      createProbe({
        success: false,
        output:
          "Negotiated TLS1.3 group: X25519MLKEM768",
        error: "Handshake failed",
        negotiatedGroup: "X25519MLKEM768",
      })
    );

    assert.equal(result.status, "UNKNOWN");
    assert.equal(
      result.keyExchangeEvidence.available,
      false
    );
  });

  it("does not claim PQC when no hybrid group is negotiated", async () => {
    const result = await scanPQCWithProbe(
      mockTLSResult,
      createProbe({
        success: false,
        output: "",
        error: "Unsupported group",
        negotiatedGroup: null,
      })
    );

    assert.equal(result.status, "UNKNOWN");
    assert.equal(
      result.keyExchangeEvidence.assessment,
      "UNKNOWN"
    );
  });

  it("does not run probes for unsupported TLS versions", async () => {
    let probeCalled = false;

    const probe: PQCProbe = async () => {
      probeCalled = true;

      return {
        success: false,
        output: "",
        error: null,
        negotiatedGroup: null,
      };
    };

    const tlsResult: TLSScanResult = {
      ...mockTLSResult,
      protocol: "TLSv1.2",
    };

    const result = await scanPQCWithProbe(
      tlsResult,
      probe
    );

    assert.equal(result.status, "UNKNOWN");
    assert.equal(probeCalled, false);
    assert.equal(result.probe.attemptedGroups.length, 0);
  });

  it("stops probing after successful hybrid negotiation", async () => {
    let probeCount = 0;

    const probe: PQCProbe = async (
      _hostname,
      _connectedIp,
      group
    ) => {
      probeCount++;

      if (group === HYBRID_GROUPS[0]) {
        return {
          success: true,
          output:
            "Negotiated TLS1.3 group: X25519MLKEM768",
          error: null,
          negotiatedGroup: "X25519MLKEM768",
        };
      }

      return {
        success: false,
        output: "",
        error: null,
        negotiatedGroup: null,
      };
    };

    const result = await scanPQCWithProbe(
      mockTLSResult,
      probe
    );

    assert.equal(result.status, "DETECTED");
    assert.equal(probeCount, 1);
    assert.equal(result.probe.attemptedGroups.length, 1);
  });

  it("includes explanations for the PQC assessment", async () => {
    const result = await scanPQCWithProbe(
      mockTLSResult,
      createProbe({
        success: false,
        output: "",
        error: "Probe failed",
        negotiatedGroup: null,
      })
    );

    assert.ok(result.explanation.length > 0);

    assert.ok(
      result.explanation.some((message) =>
        message.includes("TLSv1.3")
      )
    );
  });
});
