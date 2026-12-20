
import https from "node:https";
import { isIP } from "node:net";
import type { IncomingHttpHeaders } from "node:http";
import type { LookupFunction } from "node:net";

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_RESPONSE_SIZE = 1_000_000;
const MAX_RESPONSE_HEADERS_SIZE = 16 * 1024;

export type PinnedHttpsResult = {
  statusCode: number;
  headers: IncomingHttpHeaders;
  body: string;
  connectedIp: string;
};

export type PinnedHttpsOptions = {
  timeoutMs?: number;
  maxResponseSizeBytes?: number;
};

export async function requestPinnedHttps(
  url: URL,
  hostname: string,
  pinnedAddress: string,
  pinnedFamily: number,
  options: PinnedHttpsOptions = {}
): Promise<PinnedHttpsResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  const maxResponseSize =
    options.maxResponseSizeBytes ?? DEFAULT_MAX_RESPONSE_SIZE;

  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error("Invalid request timeout.");
  }

  if (
    !Number.isSafeInteger(maxResponseSize) ||
    maxResponseSize <= 0
  ) {
    throw new Error("Invalid response size limit.");
  }

  if (
    isIP(pinnedAddress) !== pinnedFamily ||
    (pinnedFamily !== 4 && pinnedFamily !== 6)
  ) {
    throw new Error("Invalid pinned IP address.");
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    let totalSize = 0;
    let deadline: ReturnType<typeof setTimeout> | undefined;

    const chunks: Buffer[] = [];

    let request: ReturnType<typeof https.request>;

    // Settle exactly once and preserve the original error.
    const fail = (error: Error) => {
      if (settled) return;

      settled = true;

      if (deadline) {
        clearTimeout(deadline);
      }

      reject(error);
    };

    // Return only the previously validated IP address.
    const pinnedLookup = ((
      requestedHostname: string,
      lookupOptions: any,
      callback: (...args: any[]) => void
    ) => {
      if (
        requestedHostname.toLowerCase() !== hostname.toLowerCase()
      ) {
        callback(
          new Error("Unexpected hostname during connection.")
        );
        return;
      }

      if (lookupOptions?.all) {
        callback(null, [
          {
            address: pinnedAddress,
            family: pinnedFamily,
          },
        ]);

        return;
      }

      callback(null, pinnedAddress, pinnedFamily);
    }) as LookupFunction;

    try {
      request = https.request(
        url,
        {
          method: "GET",
          lookup: pinnedLookup,

          // Keep TLS verification enabled.
          servername: isIP(hostname) ? undefined : hostname,
          rejectUnauthorized: true,

          agent: false,
          maxHeaderSize: MAX_RESPONSE_HEADERS_SIZE,

          headers: {
            "User-Agent": "SecureScan-Security-Assessment/1.0",
            Accept: "text/html,application/xhtml+xml",
            "Accept-Encoding": "identity",
            Connection: "close",
          },
        },
        (response) => {
          const statusCode = response.statusCode ?? 0;
          const headers = response.headers;
          const connectedIp = response.socket.remoteAddress;

          if (!connectedIp) {
            const error = new Error(
              "Unable to verify connected IP address."
            );

            fail(error);
            response.destroy();
            return;
          }

          const contentLengthHeader = headers["content-length"];

          const contentLength =
            typeof contentLengthHeader === "string"
              ? Number(contentLengthHeader)
              : NaN;

          // Reject oversized responses before reading their body.
          if (
            Number.isFinite(contentLength) &&
            contentLength > maxResponseSize
          ) {
            fail(
              new Error("Response exceeds the allowed size.")
            );

            response.destroy();
            return;
          }

          response.on("data", (chunk: Buffer | string) => {
            if (settled) return;

            const buffer = Buffer.isBuffer(chunk)
              ? chunk
              : Buffer.from(chunk);

            totalSize += buffer.length;

            if (totalSize > maxResponseSize) {
              fail(
                new Error("Response exceeds the allowed size.")
              );

              response.destroy();
              return;
            }

            chunks.push(buffer);
          });

          response.on("end", () => {
            if (settled) return;

            settled = true;

            if (deadline) {
              clearTimeout(deadline);
            }

            resolve({
              statusCode,
              headers,
              body: Buffer.concat(chunks).toString("utf8"),
              connectedIp,
            });
          });

          response.on("error", (error) => {
            fail(error);
          });

          response.on("aborted", () => {
            fail(new Error("Response was aborted."));
          });
        }
      );

      request.on("error", (error) => {
        fail(error);
      });

      // Total request deadline, not just socket inactivity.
      deadline = setTimeout(() => {
        const error = new Error("Request timed out.");

        fail(error);
        request.destroy(error);
      }, timeoutMs);

      request.end();
    } catch (error) {
      fail(
        error instanceof Error
          ? error
          : new Error("HTTPS connection failed.")
      );
    }
  });
}
