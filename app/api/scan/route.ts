
import { NextRequest, NextResponse } from "next/server";

import { validateDomain } from "@/lib/scanner/domain-validator";
import { scanTLS } from "@/lib/scanner/tls-scanner";
import { scanHTTPHeaders } from "@/lib/scanner/http-headers-scanner";
import { scanPQC } from "@/lib/scanner/pqc-scanner";
import { calculateRiskScore } from "@/lib/scanner/risk-score";

export async function POST(request: NextRequest) {
  try {
    // 1. Validate request content type
    const contentType = request.headers.get("content-type");

    if (!contentType?.includes("application/json")) {
      return NextResponse.json(
        {
          success: false,
          message: "Content-Type must be application/json.",
        },
        { status: 415 }
      );
    }

    // 2. Parse request body safely
    let body: unknown;

    try {
      body = await request.json();
    } catch {
      return NextResponse.json(
        {
          success: false,
          message: "Invalid JSON request body.",
        },
        { status: 400 }
      );
    }

    // 3. Validate URL input
    if (
      typeof body !== "object" ||
      body === null ||
      !("url" in body) ||
      typeof body.url !== "string"
    ) {
      return NextResponse.json(
        {
          success: false,
          message: "Please provide a valid website URL.",
        },
        { status: 400 }
      );
    }

    const inputURL = body.url.trim();

    if (!inputURL) {
      return NextResponse.json(
        {
          success: false,
          message: "Website URL cannot be empty.",
        },
        { status: 400 }
      );
    }

    // 4. Validate domain and prevent unsafe URLs
    const validation = validateDomain(inputURL);

    if (!validation.success) {
      return NextResponse.json(
        {
          success: false,
          message: validation.error,
        },
        { status: 400 }
      );
    }

    // 5. Parse validated URL
    const parsedURL = new URL(validation.url);

    // 6. Only HTTPS websites are supported
    if (parsedURL.protocol !== "https:") {
      return NextResponse.json(
        {
          success: false,
          message: "Only HTTPS websites are supported currently.",
        },
        { status: 400 }
      );
    }

    // 7. Run TLS and HTTP Headers scans simultaneously
    const [tlsResult, headersResult] = await Promise.all([
      scanTLS(parsedURL.hostname),
      scanHTTPHeaders(parsedURL.toString()),
    ]);

    // 8. Handle TLS scanning failure
    if (!tlsResult.success) {
      return NextResponse.json(
        {
          success: false,
          message: "TLS analysis could not be completed.",
          errors: {
            tls: tlsResult.error,
            headers: headersResult.success
              ? null
              : headersResult.error,
          },
        },
        { status: 502 }
      );
    }

    // 9. Run asynchronous PQC analysis
    const pqcResult = await scanPQC(tlsResult);

    // 10. Calculate overall security risk score
    const riskScore = calculateRiskScore({
      tls: tlsResult,
      httpHeaders: headersResult,
    });

    // 11. Return complete security assessment
    return NextResponse.json(
      {
        success: true,
        message: "Website security assessment completed.",

        data: {
          website: parsedURL.hostname,
          url: parsedURL.toString(),

          // TLS certificate and connection information
          tls: tlsResult,

          // HTTP security headers information
          httpHeaders: headersResult,

          // Post-Quantum Cryptography assessment
          pqc: pqcResult,

          // Overall security score and risk summary
          riskScore,

          // Scan completion information
          assessment: {
            tlsCompleted: true,
            httpHeadersCompleted: headersResult.success,
            pqcCompleted: true,
            riskScoreCompleted: true,
          },
        },
      },
      { status: 200 }
    );
  } catch (error) {
    console.error("Scan API error:", error);

    return NextResponse.json(
      {
        success: false,
        message:
          "An unexpected error occurred while scanning the website.",
      },
      { status: 500 }
    );
  }
}
