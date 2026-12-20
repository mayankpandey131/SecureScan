import jsPDF from "jspdf";
import autoTable from "jspdf-autotable";
import type { RiskScoreResult } from "@/lib/scanner/risk-score";

export type SecurityReportData = {
  website: string;
  url: string;
  tls: {
    protocol: string;
    cipher: string;
    connectedIp: string;
    publicKeyAlgorithm?: string;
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
  httpHeaders:
    | {
        success: true;
        httpStatus: number;
        redirects: number;
        headers: {
          header: string;
          title: string;
          severity: "INFO" | "LOW" | "MEDIUM" | "HIGH";
          status: "PRESENT" | "MISSING" | "MISCONFIGURED";
          description: string;
          recommendation: string;
          evidence: string | null;
        }[];
        summary: {
          total: number;
          present: number;
          missing: number;
          misconfigured: number;
        };
      }
    | { success: false; error: string };
  riskScore: RiskScoreResult;
  pqc: {
    status: "DETECTED" | "NOT_DETECTED" | "UNKNOWN";
    protocol: string;
    certificateAlgorithm: string;
    certificateAssessment: "POST_QUANTUM" | "CLASSICAL" | "UNKNOWN";
    keyExchangeEvidence: {
      available: boolean;
      algorithm: string | null;
      assessment: "POST_QUANTUM" | "CLASSICAL" | "UNKNOWN";
    };
    explanation: string[];
  };
};

type AutoTableDocument = jsPDF & {
  lastAutoTable?: { finalY: number };
};

export function generateSecurityReport(data: SecurityReportData) {
  const doc = new jsPDF();
  const tableDoc = doc as AutoTableDocument;
  const margin = 15;
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const contentWidth = pageWidth - margin * 2;

  const green: [number, number, number] = [5, 150, 105];
  const dark: [number, number, number] = [30, 41, 59];
  const gray: [number, number, number] = [100, 116, 139];

  // jsPDF has no getY()/setY(); track the vertical cursor ourselves.
  let cursorY = 20;

  const scanDate = new Date().toLocaleString("en-IN", {
    dateStyle: "medium",
    timeStyle: "short",
  });

  function ensureSpace(requiredHeight: number) {
    if (cursorY + requiredHeight > pageHeight - 18) {
      doc.addPage();
      cursorY = 20;
    }
  }

  function addHeading(title: string) {
    ensureSpace(18);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(15);
    doc.setTextColor(...dark);
    doc.text(title, margin, cursorY);
    doc.setDrawColor(...green);
    doc.line(margin, cursorY + 4, pageWidth - margin, cursorY + 4);
    cursorY += 12;
  }

  function addKeyValueRows(rows: [string, string][]) {
    ensureSpace(20);
    autoTable(doc, {
      startY: cursorY,
      head: [["Parameter", "Observed Result"]],
      body: rows,
      theme: "grid",
      margin: { left: margin, right: margin, bottom: 18 },
      styles: { fontSize: 9, cellPadding: 3, overflow: "linebreak" },
      headStyles: { fillColor: green, textColor: [255, 255, 255] },
      columnStyles: { 0: { cellWidth: 60 } },
    });
    cursorY = (tableDoc.lastAutoTable?.finalY ?? cursorY) + 8;
  }

  // Report banner
  doc.setFillColor(...dark);
  doc.rect(0, 0, pageWidth, 48, "F");
  doc.setTextColor(255, 255, 255);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(23);
  doc.text("SecureScan", margin, 19);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(13);
  doc.text("Website Security Assessment Report", margin, 29);
  doc.setFontSize(9);
  doc.text(`Generated: ${scanDate}`, margin, 39);
  cursorY = 59;

  addHeading("Website Information");
  addKeyValueRows([
    ["Website", data.website],
    ["Scanned URL", data.url],
    ["Scan Date", scanDate],
  ]);

  // Overall risk score
  addHeading("Overall Security Risk Score");
  addKeyValueRows([
    ["Security Score", `${data.riskScore.score} / 100`],
    ["Grade", data.riskScore.grade],
    ["Rating", data.riskScore.rating],
    ["Risk Category", data.riskScore.riskCategory],
    ["Critical Findings", String(data.riskScore.summary.critical)],
    ["High Findings", String(data.riskScore.summary.high)],
    ["Medium Findings", String(data.riskScore.summary.medium)],
    ["Low Findings", String(data.riskScore.summary.low)],
    ["Total Findings", String(data.riskScore.summary.total)],
    ["HTTP Headers Assessed", data.riskScore.assessment.httpHeadersAssessed ? "Yes" : "No"],
    ["PQC Included in Score", "No"],
  ]);

  if (data.riskScore.deductions.length > 0) {
    ensureSpace(25);
    autoTable(doc, {
      startY: cursorY,
      head: [["Source", "Severity", "Reason", "Deduction"]],
      body: data.riskScore.deductions.map((item) => [
        item.source,
        item.severity,
        item.reason,
        `-${item.points}`,
      ]),
      theme: "grid",
      margin: { left: margin, right: margin, bottom: 18 },
      styles: { fontSize: 8, cellPadding: 3, overflow: "linebreak" },
      headStyles: { fillColor: green, textColor: [255, 255, 255] },
      columnStyles: {
        0: { cellWidth: 35 },
        1: { cellWidth: 22 },
        2: { cellWidth: "auto" },
        3: { cellWidth: 22 },
      },
    });
    cursorY = (tableDoc.lastAutoTable?.finalY ?? cursorY) + 8;
  }

  if (data.riskScore.limitations.length > 0) {
    ensureSpace(20);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(10);
    doc.setTextColor(...dark);
    doc.text("Scoring Limitations", margin, cursorY);
    cursorY += 7;

    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(...gray);

    for (const limitation of data.riskScore.limitations) {
      const lines = doc.splitTextToSize(`- ${limitation}`, contentWidth);
      const blockHeight = lines.length * 4 + 3;
      ensureSpace(blockHeight);
      doc.text(lines, margin, cursorY);
      cursorY += blockHeight;
    }
  }

  // TLS
  addHeading("01. TLS Security Report");
  const certificate = data.tls.certificate;
  addKeyValueRows([
    ["TLS Protocol", data.tls.protocol],
    ["Cipher Suite", data.tls.cipher],
    ["Connected IP", data.tls.connectedIp],
    ["Certificate Subject", certificate.subject],
    ["Certificate Issuer", certificate.issuer],
    ["Valid From", certificate.validFrom ?? "Unavailable"],
    ["Valid Until", certificate.validTo ?? "Unavailable"],
    ["Days Until Expiry", certificate.daysUntilExpiry === null ? "Unknown" : `${certificate.daysUntilExpiry} days`],
    ["Certificate Trusted", certificate.trusted ? "Yes" : "No"],
    ["Hostname Valid", certificate.hostnameValid ? "Yes" : "No"],
    ["Certificate Expired", certificate.expired ? "Yes" : "No"],
    ["Certificate Valid", certificate.valid ? "Yes" : "No"],
    ["Public Key Algorithm", data.tls.publicKeyAlgorithm ?? "Unavailable"],
    ["SHA-256 Fingerprint", certificate.fingerprint256 ?? "Unavailable"],
  ]);

  // HTTP headers
  addHeading("02. HTTP Security Headers");
  if (data.httpHeaders.success) {
    const summary = data.httpHeaders.summary;
    addKeyValueRows([
      ["HTTP Status", String(data.httpHeaders.httpStatus)],
      ["Redirects", String(data.httpHeaders.redirects)],
      ["Total Checked", String(summary.total)],
      ["Present", String(summary.present)],
      ["Missing", String(summary.missing)],
      ["Misconfigured", String(summary.misconfigured)],
    ]);

    ensureSpace(25);
    autoTable(doc, {
      startY: cursorY,
      head: [["Header", "Severity", "Status", "Description", "Recommendation"]],
      body: data.httpHeaders.headers.map((item) => [
        item.header, item.severity, item.status, item.description, item.recommendation,
      ]),
      theme: "grid",
      margin: { left: margin, right: margin, bottom: 18 },
      styles: { fontSize: 7, cellPadding: 2, overflow: "linebreak" },
      headStyles: { fillColor: green, textColor: [255, 255, 255] },
      columnStyles: {
        0: { cellWidth: 31 },
        1: { cellWidth: 20 },
        2: { cellWidth: 25 },
        3: { cellWidth: 48 },
        4: { cellWidth: "auto" },
      },
    });
    cursorY = (tableDoc.lastAutoTable?.finalY ?? cursorY) + 8;
  } else {
    ensureSpace(18);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(9);
    doc.setTextColor(...gray);
    const errorLines = doc.splitTextToSize(
      `HTTP header analysis unavailable: ${data.httpHeaders.error}`,
      contentWidth
    );
    doc.text(errorLines, margin, cursorY);
    cursorY += errorLines.length * 5 + 8;
  }

  // PQC
  doc.addPage();
  cursorY = 20;
  addHeading("03. PQC Readiness Signals");
  addKeyValueRows([
    ["Overall PQC Status", data.pqc.status],
    ["TLS Protocol", data.pqc.protocol],
    ["Certificate Algorithm", data.pqc.certificateAlgorithm],
    ["Certificate Assessment", data.pqc.certificateAssessment],
    ["Key Exchange Evidence", data.pqc.keyExchangeEvidence.available ? "Available" : "Unavailable"],
    ["Key Exchange Algorithm", data.pqc.keyExchangeEvidence.algorithm ?? "Unknown"],
    ["Key Exchange Assessment", data.pqc.keyExchangeEvidence.assessment],
  ]);

  ensureSpace(15);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(11);
  doc.setTextColor(...dark);
  doc.text("Analysis Details", margin, cursorY);
  cursorY += 8;

  doc.setFont("helvetica", "normal");
  doc.setFontSize(9);
  doc.setTextColor(...gray);
  for (const explanation of data.pqc.explanation) {
    const lines = doc.splitTextToSize(`- ${explanation}`, contentWidth);
    const blockHeight = lines.length * 5 + 3;
    ensureSpace(blockHeight);
    doc.text(lines, margin, cursorY);
    cursorY += blockHeight;
  }

  // Disclaimer
  doc.addPage();
  cursorY = 25;
  addHeading("Report Disclaimer");
  const disclaimer =
    "This report reflects the TLS, selected HTTP security header configurations, and PQC-related signals observed during this scan. Missing headers indicate configuration gaps and do not automatically establish an exploitable vulnerability. PQC status may remain unknown when the exact negotiated key-exchange group cannot be verified. This is a limited public configuration assessment and does not certify the complete security of the website.";

  doc.setFont("helvetica", "normal");
  doc.setFontSize(10);
  doc.setTextColor(...gray);
  const disclaimerLines = doc.splitTextToSize(disclaimer, contentWidth);
  ensureSpace(disclaimerLines.length * 5 + 5);
  doc.text(disclaimerLines, margin, cursorY);

  // Footer and page numbers
  const totalPages = doc.getNumberOfPages();
  for (let page = 1; page <= totalPages; page++) {
    doc.setPage(page);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(...gray);
    doc.text("SecureScan | Website Security Assessment", margin, pageHeight - 10);
    doc.text(`Page ${page} of ${totalPages}`, pageWidth - margin, pageHeight - 10, {
      align: "right",
    });
  }

  const safeWebsite = data.website.replace(/[^a-zA-Z0-9.-]/g, "-");
  doc.save(`SecureScan-${safeWebsite}.pdf`);
}
