
import type { IncomingHttpHeaders } from "node:http";

import { validateDomain } from "./domain-validator";
import { validateDNS } from "./dns-validator";
import { requestPinnedHttps } from "./https-connection";

const MAX_REDIRECTS = 5;
const MAX_URL_LENGTH = 2048;

const REDIRECT_STATUSES = new Set([
  301,
  302,
  303,
  307,
  308,
]);

export type SecureFetchResult =
  | {
      success: true;
      url: string;
      statusCode: number;
      headers: IncomingHttpHeaders;
      body: string;
      connectedIp: string;
      redirects: number;
    }
  | {
      success: false;
      error: string;
    };

type RedirectValidationResult =
  | {
      success: true;
      url: string;
    }
  | {
      success: false;
      error: string;
    };

/**
 * Checks whether another redirect can be followed.
 */
export function canFollowRedirect(count: number): boolean {
  return (
    Number.isInteger(count) &&
    count >= 0 &&
    count < MAX_REDIRECTS
  );
}

/**
 * Validates a redirect destination.
 *
 * Cross-host HTTPS redirects are allowed.
 * Every destination must pass domain and DNS validation
 * before a network connection is established.
 */
export function validateRedirectTarget(
  location: string,
  currentUrl: string
): RedirectValidationResult {
  try {
    // 1. Validate the raw redirect location.
    if (
      typeof location !== "string" ||
      location.trim().length === 0
    ) {
      return {
        success: false,
        error: "Redirect destination is empty.",
      };
    }

    const trimmedLocation = location.trim();

    if (trimmedLocation.length > MAX_URL_LENGTH) {
      return {
        success: false,
        error: "Redirect destination URL is too long.",
      };
    }

    // Reject control characters.
    if (/[\u0000-\u001F\u007F]/.test(trimmedLocation)) {
      return {
        success: false,
        error: "Redirect destination contains invalid characters.",
      };
    }

    // 2. Resolve relative redirects against the current URL.
    const current = new URL(currentUrl);
    const target = new URL(trimmedLocation, current);

    // 3. HTTPS-only policy.
    if (target.protocol !== "https:") {
      return {
        success: false,
        error: "Only HTTPS redirects are allowed.",
      };
    }

    // 4. Reject credentials.
    if (target.username || target.password) {
      return {
        success: false,
        error: "Redirect URLs containing credentials are not allowed.",
      };
    }

    // 5. Only standard HTTPS port.
    if (target.port && target.port !== "443") {
      return {
        success: false,
        error: "Only standard HTTPS ports are allowed.",
      };
    }

    // Fragments are not sent in HTTP requests.
    target.hash = "";

    // 6. Apply the original domain validation policy.
    const validation = validateDomain(target.toString());

    if (!validation.success) {
      return {
        success: false,
        error: `Redirect destination rejected: ${validation.error}`,
      };
    }

    const validatedTarget = new URL(validation.url);

    // 7. Verify the normalized destination again.
    if (validatedTarget.protocol !== "https:") {
      return {
        success: false,
        error: "Only HTTPS redirects are allowed.",
      };
    }

    if (
      validatedTarget.username ||
      validatedTarget.password
    ) {
      return {
        success: false,
        error: "Redirect URLs containing credentials are not allowed.",
      };
    }

    if (
      validatedTarget.port &&
      validatedTarget.port !== "443"
    ) {
      return {
        success: false,
        error: "Only standard HTTPS ports are allowed.",
      };
    }

    validatedTarget.hash = "";

    return {
      success: true,
      url: validatedTarget.toString(),
    };
  } catch {
    return {
      success: false,
      error: "Invalid redirect destination.",
    };
  }
}

/**
 * Secure HTTPS fetch with manually validated redirects.
 *
 * Every destination:
 * 1. Must use HTTPS.
 * 2. Must pass domain validation.
 * 3. Must resolve to validated public IP addresses.
 * 4. Connects through a pinned DNS address.
 * 5. Is subject to the maximum redirect limit.
 */
export async function secureFetch(
  input: string
): Promise<SecureFetchResult> {
  if (
    typeof input !== "string" ||
    input.trim().length === 0
  ) {
    return {
      success: false,
      error: "Website URL cannot be empty.",
    };
  }

  if (input.trim().length > MAX_URL_LENGTH) {
    return {
      success: false,
      error: "Website URL is too long.",
    };
  }

  return fetchWithRedirects(input.trim(), 0);
}

async function fetchWithRedirects(
  input: string,
  redirectCount: number
): Promise<SecureFetchResult> {
  try {
    // 1. Validate the URL.
    const validation = validateDomain(input);

    if (!validation.success) {
      return {
        success: false,
        error: validation.error,
      };
    }

    const url = new URL(validation.url);

    // 2. Only HTTPS is supported.
    if (url.protocol !== "https:") {
      return {
        success: false,
        error: "Only HTTPS websites can be scanned.",
      };
    }

    if (url.username || url.password) {
      return {
        success: false,
        error: "URLs containing credentials are not allowed.",
      };
    }

    if (url.port && url.port !== "443") {
      return {
        success: false,
        error: "Only the standard HTTPS port is allowed.",
      };
    }

    // Remove fragments before making the request.
    url.hash = "";

    const hostname = url.hostname.toLowerCase();

    // 3. Resolve and validate DNS.
    const dnsResult = await validateDNS(hostname);

    if (!dnsResult.success) {
      return {
        success: false,
        error: dnsResult.error,
      };
    }

    const pinnedRecord = dnsResult.addresses[0];

    if (!pinnedRecord) {
      return {
        success: false,
        error: "No verified public IP address is available.",
      };
    }

    // 4. Connect directly to the validated pinned IP.
    // Hostname is retained for TLS SNI and certificate validation.
    const response = await requestPinnedHttps(
      url,
      hostname,
      pinnedRecord.address,
      pinnedRecord.family
    );

    // 5. Handle redirects manually.
    if (REDIRECT_STATUSES.has(response.statusCode)) {
      const location = response.headers.location;

      if (!location) {
        return {
          success: false,
          error: "Redirect response has no destination.",
        };
      }

      if (!canFollowRedirect(redirectCount)) {
        return {
          success: false,
          error: "Maximum redirect limit exceeded.",
        };
      }

      const redirectResult = validateRedirectTarget(
        location,
        url.toString()
      );

      if (!redirectResult.success) {
        return redirectResult;
      }

      // Every redirect repeats domain and DNS validation.
      return fetchWithRedirects(
        redirectResult.url,
        redirectCount + 1
      );
    }

    // 6. Return the final verified response.
    return {
      success: true,
      url: url.toString(),
      statusCode: response.statusCode,
      headers: response.headers,
      body: response.body,
      connectedIp: response.connectedIp,
      redirects: redirectCount,
    };
  } catch (error) {
    console.error("Secure fetch error:", error);

    return {
      success: false,
      error:
        error instanceof Error
          ? error.message
          : "Secure connection failed.",
    };
  }
}
