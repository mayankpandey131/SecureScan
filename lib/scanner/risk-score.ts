export type RiskSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH";

export type RiskFindingStatus = "PRESENT" | "MISSING" | "MISCONFIGURED";

export type RiskHeaderFinding = {
  header: string;
  title: string;
  severity: RiskSeverity;
  status: RiskFindingStatus;
};

export type RiskTLSData = {
  protocol: string;
  certificate: {
    trusted: boolean;
    hostnameValid: boolean;
    expired: boolean;
    notYetValid: boolean;
    valid: boolean;
  };
};

export type RiskScoreInput = {
  tls: RiskTLSData;
  httpHeaders:
    | { success: true; headers: RiskHeaderFinding[] }
    | { success: false; error: string };
};

export type RiskCategory = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
export type RiskGrade = "A" | "B" | "C" | "D" | "F" | "N/A";
export type RiskAssessmentStatus = "COMPLETE" | "PARTIAL";

export type RiskScoreResult = {
  /** Null means there is not enough evidence for a comparable overall score. */
  score: number | null;
  grade: RiskGrade;
  rating: string;
  riskCategory: RiskCategory;
  status: RiskAssessmentStatus;
  deductions: {
    source: string;
    reason: string;
    points: number;
    severity: RiskSeverity;
  }[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  };
  assessment: {
    tlsAssessed: true;
    httpHeadersAssessed: boolean;
    pqcIncluded: false;
    status: RiskAssessmentStatus;
  };
  limitations: string[];
};

const HEADER_PENALTIES: Record<RiskSeverity, number> = {
  INFO: 0,
  LOW: 5,
  MEDIUM: 10,
  HIGH: 15,
};

function getGrade(score: number): Exclude<RiskGrade, "N/A"> {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

function getRating(grade: Exclude<RiskGrade, "N/A">): string {
  const ratings = {
    A: "Excellent",
    B: "Good",
    C: "Moderate",
    D: "Weak",
    F: "Poor",
  };
  return ratings[grade];
}

function getRiskCategory(score: number): Exclude<RiskCategory, "UNKNOWN"> {
  if (score < 40) return "CRITICAL";
  if (score < 60) return "HIGH";
  if (score < 80) return "MEDIUM";
  return "LOW";
}

export function calculateRiskScore(input: RiskScoreInput): RiskScoreResult {
  const headersAssessed = input.httpHeaders.success;
  const status: RiskAssessmentStatus = headersAssessed ? "COMPLETE" : "PARTIAL";
  let calculatedScore = 100;

  const deductions: RiskScoreResult["deductions"] = [];
  const summary = { critical: 0, high: 0, medium: 0, low: 0, total: 0 };

  function recordFinding(
    source: string,
    reason: string,
    points: number,
    severity: RiskSeverity,
    applyToScore: boolean
  ) {
    if (points <= 0) return;
    deductions.push({ source, reason, points, severity });
    if (applyToScore) calculatedScore -= points;

    if (severity === "HIGH") summary.high += 1;
    else if (severity === "MEDIUM") summary.medium += 1;
    else if (severity === "LOW") summary.low += 1;
  }

  // TLS findings are still reported during a partial assessment, but they
  // cannot produce an overall score when the HTTP checks did not complete.
  const certificate = input.tls.certificate;
  const canScore = headersAssessed;

  if (certificate.expired) {
    recordFinding("TLS Certificate", "Certificate has expired.", 30, "HIGH", canScore);
  } else if (certificate.notYetValid) {
    recordFinding("TLS Certificate", "Certificate is not yet valid.", 20, "HIGH", canScore);
  }

  if (!certificate.trusted) {
    recordFinding("TLS Trust", "Certificate is not trusted by the scanner.", 20, "HIGH", canScore);
  }

  if (!certificate.hostnameValid) {
    recordFinding(
      "Hostname Validation",
      "Certificate hostname does not match the scanned domain.",
      25,
      "HIGH",
      canScore
    );
  }

  const protocol = input.tls.protocol.toUpperCase();
  if (
    protocol.includes("TLSV1.0") ||
    protocol.includes("TLSV1.1") ||
    protocol.includes("TLS 1.0") ||
    protocol.includes("TLS 1.1")
  ) {
    recordFinding(
      "TLS Protocol",
      `Outdated TLS protocol detected: ${input.tls.protocol}.`,
      20,
      "HIGH",
      canScore
    );
  }

  if (input.httpHeaders.success) {
    for (const finding of input.httpHeaders.headers) {
      if (finding.status === "PRESENT") continue;
      recordFinding(
        "HTTP Security Header",
        `${finding.header}: ${finding.status.toLowerCase()}.`,
        HEADER_PENALTIES[finding.severity],
        finding.severity,
        true
      );
    }
  }

  summary.total = summary.critical + summary.high + summary.medium + summary.low;

  const limitations: string[] = [];
  if (!headersAssessed) {
    limitations.push(
      "HTTP security headers could not be assessed. An overall score is withheld because the assessment is incomplete."
    );
  }
  limitations.push(
    "PQC readiness is excluded because exact negotiated key-exchange evidence is not currently available."
  );
  limitations.push(
    "This score is a preliminary configuration-risk indicator, not a complete vulnerability assessment."
  );

  if (!headersAssessed) {
    return {
      score: null,
      grade: "N/A",
      rating: "Partial assessment",
      riskCategory: "UNKNOWN",
      status,
      deductions,
      summary,
      assessment: {
        tlsAssessed: true,
        httpHeadersAssessed: false,
        pqcIncluded: false,
        status,
      },
      limitations,
    };
  }

  const score = Math.max(0, Math.min(100, calculatedScore));
  const grade = getGrade(score);

  return {
    score,
    grade,
    rating: getRating(grade),
    riskCategory: getRiskCategory(score),
    status,
    deductions,
    summary,
    assessment: {
      tlsAssessed: true,
      httpHeadersAssessed: true,
      pqcIncluded: false,
      status,
    },
    limitations,
  };
}
