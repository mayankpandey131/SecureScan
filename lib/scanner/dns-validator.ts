
import { lookup } from "node:dns/promises";
import ipaddr from "ipaddr.js";

export type DNSValidationResult =
  | {
      success: true;
      domain: string;
      addresses: {
        address: string;
        family: number;
      }[];
    }
  | {
      success: false;
      error: string;
    };

export async function validateDNS(
  domain: string
): Promise<DNSValidationResult> {
  try {
    // 1. Validate input
    if (!domain || typeof domain !== "string") {
      return {
        success: false,
        error: "A valid domain is required.",
      };
    }

    // 2. Normalize hostname
    const hostname = domain.trim().toLowerCase();

    if (!hostname) {
      return {
        success: false,
        error: "A valid domain is required.",
      };
    }

    // 3. Resolve IPv4 and IPv6
    const records = await lookup(hostname, {
      all: true,
      verbatim: true,
    });

    if (records.length === 0) {
      return {
        success: false,
        error: "Domain did not resolve to any IP address.",
      };
    }

    // 4. Validate every DNS record
    for (const record of records) {
      if (!ipaddr.isValid(record.address)) {
        return {
          success: false,
          error: "DNS returned an invalid IP address.",
        };
      }

      const parsedAddress = ipaddr.parse(record.address);

      if (record.family !== 4 && record.family !== 6) {
        return {
          success: false,
          error: "Unsupported IP address family.",
        };
      }

      // 5. Reject IPv4-mapped IPv6
      if (
        parsedAddress.kind() === "ipv6" &&
        parsedAddress.range() === "ipv4Mapped"
      ) {
        return {
          success: false,
          error: "IPv4-mapped IPv6 addresses are not allowed.",
        };
      }

      // 6. Reject non-global address ranges
      if (parsedAddress.range() !== "unicast") {
        return {
          success: false,
          error: "Domain resolves to a private or restricted IP address.",
        };
      }
    }

    // 7. Return verified addresses
    return {
      success: true,
      domain: hostname,
      addresses: records.map((record) => ({
        address: record.address,
        family: record.family,
      })),
    };
  } catch (error) {
    console.error("DNS validation error:", error);

    return {
      success: false,
      error: "Unable to resolve this domain. Check the domain and try again.",
    };
  }
}
