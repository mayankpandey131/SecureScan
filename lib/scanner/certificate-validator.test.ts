
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { evaluateCertificate } from "./certificate-validator";

describe("Certificate Validator", () => {
  const now = new Date("2026-12-16T10:00:00Z").getTime();

  const validFrom = new Date("2026-01-01T00:00:00Z");
  const validTo = new Date("2027-12-31T23:59:59Z");

  it("accepts a valid trusted certificate", () => {
    const result = evaluateCertificate({
      validFrom,
      validTo,
      hostnameValid: true,
      trusted: true,
      now,
    });

    assert.equal(result.valid, true);
    assert.equal(result.trusted, true);
    assert.equal(result.hostnameValid, true);
    assert.equal(result.expired, false);
    assert.equal(result.notYetValid, false);
  });

  it("detects an expired certificate", () => {
    const result = evaluateCertificate({
      validFrom,
      validTo: new Date("2026-01-01T00:00:00Z"),
      hostnameValid: true,
      trusted: true,
      now,
    });

    assert.equal(result.expired, true);
    assert.equal(result.valid, false);
  });

  it("detects a certificate that is not yet valid", () => {
    const result = evaluateCertificate({
      validFrom: new Date("2027-01-01T00:00:00Z"),
      validTo,
      hostnameValid: true,
      trusted: true,
      now,
    });

    assert.equal(result.notYetValid, true);
    assert.equal(result.valid, false);
  });

  it("rejects a hostname mismatch", () => {
    const result = evaluateCertificate({
      validFrom,
      validTo,
      hostnameValid: false,
      trusted: true,
      now,
    });

    assert.equal(result.hostnameValid, false);
    assert.equal(result.valid, false);
  });

  it("rejects an untrusted certificate", () => {
    const result = evaluateCertificate({
      validFrom,
      validTo,
      hostnameValid: true,
      trusted: false,
      now,
    });

    assert.equal(result.trusted, false);
    assert.equal(result.valid, false);
  });

  it("rejects missing certificate validity dates", () => {
    const result = evaluateCertificate({
      validFrom: null,
      validTo: null,
      hostnameValid: true,
      trusted: true,
      now,
    });

    assert.equal(result.valid, false);
    assert.equal(result.expired, false);
    assert.equal(result.notYetValid, false);
  });
});
