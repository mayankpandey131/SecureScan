
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import * as tls from "node:tls";

import { scanTLS } from "./tls-scanner";
import { evaluateCertificate } from "./certificate-validator";

const LOCAL_TEST_HOST = "127.0.0.1";
const LOCAL_TEST_SERVER_NAME = "localhost";

type LocalCertificateResult = {
  hostnameValid: boolean;
  trusted: boolean;
  validFrom: Date | null;
  validTo: Date | null;
};

function inspectLocalCertificate(
  port: number
): Promise<LocalCertificateResult> {
  return new Promise((resolve, reject) => {
    let settled = false;

    const socket = tls.connect({
      host: LOCAL_TEST_HOST,
      port,
      servername: LOCAL_TEST_SERVER_NAME,
      rejectUnauthorized: false,
    });

    const timeout = setTimeout(() => {
      finish(new Error(`Local TLS server timed out on port ${port}.`));
    }, 5000);

    function finish(
      error: Error | null,
      result?: LocalCertificateResult
    ) {
      if (settled) return;

      settled = true;
      clearTimeout(timeout);
      socket.destroy();

      if (error) {
        reject(error);
      } else if (result) {
        resolve(result);
      } else {
        reject(new Error("Certificate inspection failed."));
      }
    }

    socket.once("secureConnect", () => {
      try {
        const certificate = socket.getPeerCertificate();

        if (!certificate || !certificate.raw) {
          finish(new Error("Server did not provide a certificate."));
          return;
        }

        const hostnameError = tls.checkServerIdentity(
          LOCAL_TEST_SERVER_NAME,
          certificate
        );

        const validFromDate = certificate.valid_from
          ? new Date(certificate.valid_from)
          : null;

        const validToDate = certificate.valid_to
          ? new Date(certificate.valid_to)
          : null;

        const validFrom =
          validFromDate && !Number.isNaN(validFromDate.getTime())
            ? validFromDate
            : null;

        const validTo =
          validToDate && !Number.isNaN(validToDate.getTime())
            ? validToDate
            : null;

        finish(null, {
          hostnameValid: !hostnameError,
          trusted: socket.authorized === true,
          validFrom,
          validTo,
        });
      } catch (error) {
        finish(
          error instanceof Error
            ? error
            : new Error("Unable to inspect local certificate.")
        );
      }
    });

    socket.once("error", (error) => {
      finish(error);
    });
  });
}

describe("TLS Scanner", () => {
  // Existing production scanner tests

  it("rejects an empty hostname", async () => {
    const result = await scanTLS("");

    assert.equal(result.success, false);

    if (!result.success) {
      assert.equal(
        result.error,
        "A valid domain hostname is required."
      );
    }
  });

  it("rejects localhost", async () => {
    const result = await scanTLS("localhost");

    assert.equal(result.success, false);
  });

  it("rejects an IP address instead of a domain", async () => {
    const result = await scanTLS("192.168.1.1");

    assert.equal(result.success, false);
  });

  it("rejects an invalid hostname", async () => {
    const result = await scanTLS("invalid-domain");

    assert.equal(result.success, false);
  });

  it("scans a public domain and returns TLS information", async () => {
    const result = await scanTLS("example.com");

    assert.equal(result.success, true);

    if (result.success) {
      assert.equal(result.hostname, "example.com");

      assert.ok(result.connectedIp.length > 0);
      assert.ok(result.protocol.length > 0);
      assert.ok(result.cipher.length > 0);

      assert.ok(result.certificate);
    }
  });

  it("returns certificate validation details", async () => {
    const result = await scanTLS("example.com");

    assert.equal(result.success, true);

    if (result.success) {
      const certificate = result.certificate;

      assert.equal(typeof certificate.trusted, "boolean");
      assert.equal(typeof certificate.hostnameValid, "boolean");
      assert.equal(typeof certificate.expired, "boolean");
      assert.equal(typeof certificate.notYetValid, "boolean");
      assert.equal(typeof certificate.valid, "boolean");

      assert.ok(certificate.subject.length > 0);
      assert.ok(certificate.issuer.length > 0);

      assert.ok(
        certificate.validFrom === null ||
          !Number.isNaN(Date.parse(certificate.validFrom))
      );

      assert.ok(
        certificate.validTo === null ||
          !Number.isNaN(Date.parse(certificate.validTo))
      );
    }
  });

  // Real local TLS certificate integration tests

  it("inspects a real local valid certificate", async () => {
    const certificate = await inspectLocalCertificate(8443);

    const result = evaluateCertificate({
      ...certificate,
    });

    assert.ok(certificate.validFrom);
    assert.ok(certificate.validTo);

    assert.equal(result.expired, false);
    assert.equal(result.notYetValid, false);

    console.log("Local valid certificate:", result);
  });

  it("detects a real local expired certificate", async () => {
    const certificate = await inspectLocalCertificate(8444);

    const result = evaluateCertificate({
      ...certificate,
    });

    assert.equal(result.expired, true);
    assert.equal(result.valid, false);

    console.log("Local expired certificate:", result);
  });

  it("detects a real local future certificate", async () => {
    const certificate = await inspectLocalCertificate(8445);

    const result = evaluateCertificate({
      ...certificate,
    });

    assert.equal(result.notYetValid, true);
    assert.equal(result.valid, false);

    console.log("Local future certificate:", result);
  });
});
