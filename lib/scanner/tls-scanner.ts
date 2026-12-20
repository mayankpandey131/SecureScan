
import * as tls from "node:tls";
import { isIP } from "node:net";
import { X509Certificate } from "node:crypto";

import { validateDNS } from "./dns-validator";
import { evaluateCertificate } from "./certificate-validator";

const TLS_TIMEOUT_MS = 10_000;

export type TLSScanResult = {
  success: true;
  hostname: string;
  connectedIp: string;
  protocol: string;
  cipher: string;

  keyExchange: {
    type: string;
    name: string;
    size: number;
  } | null;

  publicKeyAlgorithm: string;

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

export type TLSScanError = {
  success: false;
  error: string;
};

export type TLSScanResponse = TLSScanResult | TLSScanError;

function getCertificateName(
  value: string | string[] | undefined
): string {
  if (Array.isArray(value)) {
    return value.join(", ");
  }

  return value || "Unknown";
}

function getDate(value?: string): Date | null {
  if (!value) return null;

  const date = new Date(value);

  return Number.isNaN(date.getTime()) ? null : date;
}

function getDaysUntilExpiry(expiryDate: Date): number {
  const difference = expiryDate.getTime() - Date.now();

  return Math.ceil(difference / (1000 * 60 * 60 * 24));
}

function getKeyExchangeInfo(
  socket: tls.TLSSocket
): TLSScanResult["keyExchange"] {
  const ephemeralInfo: unknown = socket.getEphemeralKeyInfo();

  if (
    typeof ephemeralInfo !== "object" ||
    ephemeralInfo === null
  ) {
    return null;
  }

  const info = ephemeralInfo as Record<string, unknown>;

  if (
    typeof info.type !== "string" ||
    typeof info.name !== "string" ||
    typeof info.size !== "number"
  ) {
    return null;
  }

  return {
    type: info.type,
    name: info.name,
    size: info.size,
  };
}

export async function scanTLS(
  inputHostname: string
): Promise<TLSScanResponse> {
  const hostname = inputHostname.trim().toLowerCase();

  // 1. Validate hostname.
  if (!hostname || isIP(hostname)) {
    return {
      success: false,
      error: "A valid domain hostname is required.",
    };
  }

  // 2. Resolve and validate DNS records.
  const dnsResult = await validateDNS(hostname);

  if (!dnsResult.success) {
    return {
      success: false,
      error: dnsResult.error,
    };
  }

  const pinnedAddress = dnsResult.addresses[0];

  if (!pinnedAddress) {
    return {
      success: false,
      error: "No valid public IP address was found.",
    };
  }

  return new Promise((resolve) => {
    let settled = false;
    let deadline: ReturnType<typeof setTimeout> | undefined;
    let socket: tls.TLSSocket | undefined;

    // Resolve only once and clean up resources.
    const finish = (result: TLSScanResponse) => {
      if (settled) return;

      settled = true;

      if (deadline) {
        clearTimeout(deadline);
      }

      socket?.destroy();
      resolve(result);
    };

    try {
      // 3. Connect to the validated IP.
      // SNI uses the original hostname.
      // Certificate verification is evaluated separately below.
      socket = tls.connect({
        host: pinnedAddress.address,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
      });

      socket.once("secureConnect", () => {
        try {
          if (!socket) {
            finish({
              success: false,
              error: "TLS socket is unavailable.",
            });
            return;
          }

          // 4. Retrieve the server certificate.
          const certificate = socket.getPeerCertificate(true);

          if (!certificate || !certificate.raw) {
            finish({
              success: false,
              error:
                "The website did not provide a usable TLS certificate.",
            });
            return;
          }

          // 5. Verify the actual connected IP.
          const remoteAddress = socket.remoteAddress;

          if (!remoteAddress || isIP(remoteAddress) === 0) {
            finish({
              success: false,
              error: "Unable to verify the connected server IP.",
            });
            return;
          }

          const normalizedRemote = remoteAddress.toLowerCase();
          const normalizedPinned = pinnedAddress.address.toLowerCase();

          const sameAddress =
            normalizedRemote === normalizedPinned ||
            normalizedRemote === `::ffff:${normalizedPinned}`;

          if (!sameAddress) {
            finish({
              success: false,
              error:
                "Connected IP does not match the validated DNS address.",
            });
            return;
          }

          // 6. Verify certificate hostname.
          const hostnameError = tls.checkServerIdentity(
            hostname,
            certificate
          );

          const hostnameValid = !hostnameError;

          // 7. Read certificate validity dates.
          const validFrom = getDate(certificate.valid_from);
          const validTo = getDate(certificate.valid_to);

          // 8. Check certificate trust.
          const trusted = socket.authorized === true;

          const authorizationError = socket.authorizationError
            ? String(socket.authorizationError)
            : null;

          // 9. Central certificate validation.
          const validation = evaluateCertificate({
            validFrom,
            validTo,
            hostnameValid,
            trusted,
          });

          // 10. Retrieve negotiated TLS information.
          const cipherInfo = socket.getCipher();

          // 11. Retrieve observable key exchange information.
          const keyExchange = getKeyExchangeInfo(socket);

          // 12. Inspect certificate public key algorithm.
          const x509Certificate = new X509Certificate(
            certificate.raw
          );

          const publicKeyAlgorithm =
            x509Certificate.publicKey.asymmetricKeyType ??
            "Unknown";

          // 13. Return complete TLS scan result.
          finish({
            success: true,
            hostname,
            connectedIp: remoteAddress,
            protocol: socket.getProtocol() ?? "UNKNOWN",
            cipher: cipherInfo?.name ?? "UNKNOWN",

            keyExchange,
            publicKeyAlgorithm,

            certificate: {
              subject: getCertificateName(
                certificate.subject?.CN
              ),

              issuer: getCertificateName(
                certificate.issuer?.CN ??
                  certificate.issuer?.O
              ),

              validFrom: validFrom?.toISOString() ?? null,
              validTo: validTo?.toISOString() ?? null,

              daysUntilExpiry: validTo
                ? getDaysUntilExpiry(validTo)
                : null,

              fingerprint256:
                certificate.fingerprint256 ?? null,

              hostnameValid: validation.hostnameValid,
              trusted: validation.trusted,
              expired: validation.expired,
              notYetValid: validation.notYetValid,
              valid: validation.valid,

              authorizationError,
            },
          });
        } catch (error) {
          finish({
            success: false,
            error:
              error instanceof Error
                ? error.message
                : "Unable to analyze the TLS certificate.",
          });
        }
      });

      // 14. Handle TLS connection errors.
      socket.once("error", (error) => {
        finish({
          success: false,
          error: `TLS connection failed: ${error.message}`,
        });
      });

      // 15. Apply total connection timeout.
      deadline = setTimeout(() => {
        finish({
          success: false,
          error: "TLS connection timed out.",
        });
      }, TLS_TIMEOUT_MS);
    } catch (error) {
      finish({
        success: false,
        error:
          error instanceof Error
            ? error.message
            : "Unable to establish TLS connection.",
      });
    }
  });
}
