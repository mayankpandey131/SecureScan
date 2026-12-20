
import { isIP } from "node:net";
import { domainToASCII } from "node:url";

export type DomainValidationResult =
  | {
      success: true;
      domain: string;
      url: string;
    }
  | {
      success: false;
      error: string;
    };

export function validateDomain(
  input: string
): DomainValidationResult {
  try {
    // 1. Check empty input
    if (!input || typeof input !== "string") {
      return {
        success: false,
        error: "Please enter a website domain.",
      };
    }

    // 2. Remove unnecessary spaces
    const trimmedInput = input.trim();

    if (trimmedInput.length > 2048) {
      return {
        success: false,
        error: "Website URL is too long.",
      };
    }

    // 3. Add HTTPS if protocol is missing
    const normalizedInput =
      /^[a-zA-Z][a-zA-Z\d+.-]*:\/\//.test(trimmedInput)
        ? trimmedInput
        : `https://${trimmedInput}`;

    // 4. Parse URL
    const parsedUrl = new URL(normalizedInput);

    // 5. Allow only HTTP and HTTPS
    if (
      parsedUrl.protocol !== "http:" &&
      parsedUrl.protocol !== "https:"
    ) {
      return {
        success: false,
        error: "Only HTTP and HTTPS websites are allowed.",
      };
    }

    // 6. Reject username and password in URL
    if (parsedUrl.username || parsedUrl.password) {
      return {
        success: false,
        error: "URLs containing credentials are not allowed.",
      };
    }

    // 7. Allow only standard web ports
    if (
      parsedUrl.port &&
      parsedUrl.port !== "80" &&
      parsedUrl.port !== "443"
    ) {
      return {
        success: false,
        error: "Only standard HTTP and HTTPS ports are allowed.",
      };
    }

    // 8. Normalize international domain names
    const hostname = domainToASCII(
      parsedUrl.hostname.toLowerCase()
    );

    if (!hostname) {
      return {
        success: false,
        error: "Invalid domain name.",
      };
    }

    // 9. Reject IP addresses
    if (isIP(hostname)) {
      return {
        success: false,
        error: "IP addresses are not allowed. Enter a public domain.",
      };
    }

    // 10. Reject local and internal hostnames
    const blockedHostnames = [
      "localhost",
      "metadata.google.internal",
    ];

    if (
      blockedHostnames.includes(hostname) ||
      hostname.endsWith(".localhost") ||
      hostname.endsWith(".local") ||
      hostname.endsWith(".internal")
    ) {
      return {
        success: false,
        error: "Local and internal domains are not allowed.",
      };
    }

    // 11. Basic domain format validation
    if (
      hostname.length > 253 ||
      !hostname.includes(".")
    ) {
      return {
        success: false,
        error: "Please enter a valid public domain.",
      };
    }

    const labels = hostname.split(".");

    const validLabels = labels.every((label) => {
      return (
        label.length >= 1 &&
        label.length <= 63 &&
        /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
      );
    });

    if (!validLabels) {
      return {
        success: false,
        error: "Invalid domain format.",
      };
    }

    // 12. Reject reserved example/test domains
    const blockedSuffixes = [
      ".example",
      ".test",
      ".invalid",
      ".onion",
    ];

    if (
      blockedSuffixes.some((suffix) =>
        hostname.endsWith(suffix)
      )
    ) {
      return {
        success: false,
        error: "This domain is not eligible for scanning.",
      };
    }

    // 13. Build normalized URL
    const normalizedUrl = new URL(parsedUrl.toString());

    normalizedUrl.hostname = hostname;
    normalizedUrl.hash = "";

    return {
      success: true,
      domain: hostname,
      url: normalizedUrl.toString(),
    };

  } catch {
    return {
      success: false,
      error: "Please enter a valid website URL.",
    };
  }
}
