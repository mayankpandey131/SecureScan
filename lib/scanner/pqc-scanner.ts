
import { spawn } from "node:child_process";
import type { TLSScanResult } from "./tls-scanner";

export type PQCAssessment =
  | "POST_QUANTUM"
  | "CLASSICAL"
  | "UNKNOWN";

export type PQCScanResult = {
  status: "DETECTED" | "NOT_DETECTED" | "UNKNOWN";
  protocol: string;
  certificateAlgorithm: string;
  certificateAssessment: PQCAssessment;

  keyExchangeEvidence: {
    available: boolean;
    algorithm: string | null;
    assessment: PQCAssessment;
  };

  probe: {
    tool: string;
    successful: boolean;
    attemptedGroups: string[];
  };

  explanation: string[];
};

export type ProbeResult = {
  success: boolean;
  output: string;
  error: string | null;
  negotiatedGroup: string | null;
};

export type PQCProbe = (
  hostname: string,
  connectedIp: string,
  group: string
) => Promise<ProbeResult>;

const OPENSSL_TIMEOUT_MS = 10_000;
const MAX_OUTPUT_SIZE = 64 * 1024;

function getOpenSSLExecutable(): string {
  if (process.env.OPENSSL_PATH) {
    return process.env.OPENSSL_PATH;
  }

  if (process.platform === "win32") {
    return "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe";
  }

  return "openssl";
}

export const HYBRID_GROUPS = [
  "X25519MLKEM768",
  "X448MLKEM1024",
  "SecP256r1MLKEM768",
  "SecP384r1MLKEM1024",
];

const CLASSICAL_GROUPS = [
  "X25519",
  "X448",
  "secp256r1",
  "secp384r1",
  "secp521r1",
  "prime256v1",
];

function assessCertificateAlgorithm(
  algorithm: string
): PQCAssessment {
  const normalized = algorithm.toLowerCase();

  const postQuantumAlgorithms = [
    "ml-dsa",
    "dilithium",
    "falcon",
    "sphincs",
    "slh-dsa",
  ];

  if (
    postQuantumAlgorithms.some((name) =>
      normalized.includes(name)
    )
  ) {
    return "POST_QUANTUM";
  }

  const classicalAlgorithms = [
    "rsa",
    "ec",
    "ed25519",
    "ed448",
    "dsa",
  ];

  if (
    classicalAlgorithms.some((name) =>
      normalized.includes(name)
    )
  ) {
    return "CLASSICAL";
  }

  return "UNKNOWN";
}

function classifyNegotiatedGroup(
  group: string
): PQCAssessment {
  const normalized = group.toLowerCase();

  if (
    HYBRID_GROUPS.some(
      (name) => name.toLowerCase() === normalized
    )
  ) {
    return "POST_QUANTUM";
  }

  if (
    CLASSICAL_GROUPS.some(
      (name) => name.toLowerCase() === normalized
    )
  ) {
    return "CLASSICAL";
  }

  return "UNKNOWN";
}

function extractNegotiatedGroup(
  output: string
): string | null {
  const match = output.match(
    /Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)/i
  );

  return match?.[1] ?? null;
}

function runOpenSSLProbe(
  hostname: string,
  connectedIp: string,
  group: string
): Promise<ProbeResult> {
  return new Promise((resolve) => {
    const executable = getOpenSSLExecutable();

    const formattedIp = connectedIp.includes(":")
      ? `[${connectedIp}]`
      : connectedIp;

    const args = [
      "s_client",
      "-connect",
      `${formattedIp}:443`,
      "-servername",
      hostname,
      "-tls1_3",
      "-groups",
      group,
      "-brief",
      "-no-interactive",
    ];

    let output = "";
    let settled = false;
    let timeout: ReturnType<typeof setTimeout>;

    const finish = (
      success: boolean,
      error: string | null = null
    ) => {
      if (settled) return;

      settled = true;
      clearTimeout(timeout);

      resolve({
        success,
        output,
        error,
        negotiatedGroup: extractNegotiatedGroup(output),
      });
    };

    let child;

    try {
      child = spawn(executable, args, {
        shell: false,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (error) {
      resolve({
        success: false,
        output: "",
        error:
          error instanceof Error
            ? error.message
            : "Unable to start OpenSSL.",
        negotiatedGroup: null,
      });
      return;
    }

    timeout = setTimeout(() => {
      finish(false, "OpenSSL handshake probe timed out.");
      child.kill();
    }, OPENSSL_TIMEOUT_MS);

    const collectOutput = (chunk: Buffer) => {
      if (settled) return;

      output += chunk.toString();

      if (output.length > MAX_OUTPUT_SIZE) {
        finish(
          false,
          "OpenSSL output exceeded the allowed size."
        );
        child.kill();
      }
    };

    child.stdout.on("data", collectOutput);
    child.stderr.on("data", collectOutput);

    child.once("error", (error) => {
      finish(
        false,
        `OpenSSL could not be started: ${error.message}`
      );
    });

    child.once("close", (code) => {
      if (settled) return;

      const negotiatedGroup =
        extractNegotiatedGroup(output);

      const successful =
        code === 0 && negotiatedGroup !== null;

      finish(
        successful,
        successful
          ? null
          : "OpenSSL handshake did not complete successfully."
      );
    });
  });
}

function createUnknownResult(
  tlsResult: TLSScanResult,
  certificateAlgorithm: string,
  certificateAssessment: PQCAssessment,
  attemptedGroups: string[],
  explanation: string[],
  probeSuccessful = false
): PQCScanResult {
  return {
    status: "UNKNOWN",
    protocol: tlsResult.protocol,
    certificateAlgorithm,
    certificateAssessment,

    keyExchangeEvidence: {
      available: false,
      algorithm: null,
      assessment: "UNKNOWN",
    },

    probe: {
      tool: "OpenSSL",
      successful: probeSuccessful,
      attemptedGroups,
    },

    explanation,
  };
}

/**
 * Performs PQC assessment with an injectable probe.
 * Tests can supply a mock probe to avoid real network calls.
 */
export async function scanPQCWithProbe(
  tlsResult: TLSScanResult,
  probe: PQCProbe
): Promise<PQCScanResult> {
  const certificateAlgorithm =
    tlsResult.publicKeyAlgorithm || "Unknown";

  const certificateAssessment =
    assessCertificateAlgorithm(certificateAlgorithm);

  const explanation: string[] = [];
  const attemptedGroups: string[] = [];

  explanation.push(
    `The TLS scanner observed ${tlsResult.protocol}.`
  );

  explanation.push(
    `The server certificate uses ${certificateAlgorithm}.`
  );

  if (certificateAssessment === "CLASSICAL") {
    explanation.push(
      "The certificate uses a classical public-key algorithm."
    );
  } else if (certificateAssessment === "POST_QUANTUM") {
    explanation.push(
      "A recognized post-quantum certificate algorithm was identified."
    );
  } else {
    explanation.push(
      "The certificate algorithm could not be classified."
    );
  }

  if (tlsResult.protocol !== "TLSv1.3") {
    explanation.push(
      "The OpenSSL key-exchange probe currently supports TLS 1.3 only."
    );

    explanation.push(
      "PQC status remains unknown because a supported handshake could not be assessed."
    );

    return createUnknownResult(
      tlsResult,
      certificateAlgorithm,
      certificateAssessment,
      attemptedGroups,
      explanation
    );
  }

  const hostname = tlsResult.hostname;
  const connectedIp = tlsResult.connectedIp;

  if (!hostname || !connectedIp) {
    explanation.push(
      "The hostname or validated connection IP is unavailable."
    );

    return createUnknownResult(
      tlsResult,
      certificateAlgorithm,
      certificateAssessment,
      attemptedGroups,
      explanation
    );
  }

  for (const group of HYBRID_GROUPS) {
    attemptedGroups.push(group);

    const result = await probe(
      hostname,
      connectedIp,
      group
    );

    if (result.success && result.negotiatedGroup) {
      const assessment = classifyNegotiatedGroup(
        result.negotiatedGroup
      );

      explanation.push(
        `OpenSSL negotiated TLS 1.3 group ${result.negotiatedGroup}.`
      );

      if (assessment === "POST_QUANTUM") {
        explanation.push(
          "A recognized hybrid post-quantum key-exchange group was successfully negotiated."
        );

        explanation.push(
          "This OpenSSL probe demonstrated hybrid PQC key-exchange support for the tested endpoint."
        );

        return {
          status: "DETECTED",
          protocol: tlsResult.protocol,
          certificateAlgorithm,
          certificateAssessment,

          keyExchangeEvidence: {
            available: true,
            algorithm: result.negotiatedGroup,
            assessment,
          },

          probe: {
            tool: "OpenSSL",
            successful: true,
            attemptedGroups,
          },

          explanation,
        };
      }
    }

    if (result.error) {
      explanation.push(
        `${group} probe: ${result.error}`
      );
    }
  }

  explanation.push(
    "No recognized hybrid group was successfully negotiated by the tested probes."
  );

  explanation.push(
    "This does not prove that the endpoint lacks PQC support; unsupported groups, network restrictions, or probe failures may affect the result."
  );

  explanation.push(
    "PQC status remains UNKNOWN because no positive hybrid negotiation evidence was obtained."
  );

  return createUnknownResult(
    tlsResult,
    certificateAlgorithm,
    certificateAssessment,
    attemptedGroups,
    explanation
  );
}

/**
 * Production entry point: uses the real OpenSSL probe.
 */
export async function scanPQC(
  tlsResult: TLSScanResult
): Promise<PQCScanResult> {
  return scanPQCWithProbe(
    tlsResult,
    runOpenSSLProbe
  );
}
