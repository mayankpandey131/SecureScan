# 🛡️ SecureScan

### Website Security Scanning & Risk Assessment Platform

SecureScan is a web-based security assessment platform designed to analyze website security configurations, identify potential security weaknesses, and evaluate overall security risks.

It integrates multiple security scanning modules into a centralized dashboard, allowing users to perform website security assessments and generate detailed security reports.

---

## 🚀 Key Features

- **Centralized Dashboard:** Access website security scanning functionality through a unified interface.
- **SSL/TLS Certificate Validation:** Checks certificate validity, expiration dates, hostname validation, and trust status.
- **DNS Security Validation:** Performs DNS-related validation checks.
- **Domain Validation:** Evaluates domain-related security information.
- **HTTPS Connection Scanning:** Analyzes HTTPS connection security.
- **HTTP Security Headers Scanning:** Checks website HTTP security header configurations.
- **TLS Security Scanning:** Evaluates TLS-related security configurations.
- **Post-Quantum Cryptography (PQC) Scanning:** Includes a dedicated module for post-quantum cryptography-related checks.
- **Risk Scoring:** Evaluates security findings through a risk assessment module.
- **Secure Fetch:** Provides functionality for handling remote website requests.
- **PDF Security Reports:** Generates security assessment reports in PDF format.

---

## 🛠️ Tech Stack

| Technology | Purpose |
|---|---|
| Next.js | Full-stack web application framework |
| React.js | Building interactive user interfaces |
| TypeScript | Type-safe application development |
| Node.js | JavaScript runtime environment |
| PDF Generation | Generating security assessment reports |

---

## 🏗️ Project Architecture

```text
                  User
                    |
                    v
              Next.js Frontend
                    |
                    v
                Dashboard
                    |
                    v
                 Scan API
                    |
                    v
            Security Scanner
                    |
       +------------+------------+
       |            |            |
       v            v            v
   Certificate     DNS         Domain
   Validator     Validator    Validator
       |
       +----------------------------+
       |             |              |
       v             v              v
    HTTPS/TLS    HTTP Headers      PQC
     Scanner       Scanner       Scanner
       |             |              |
       +-------------+--------------+
                     |
                     v
                Risk Scoring
                     |
                     v
               Security Report
                     |
                     v
                 PDF Output
```

---

## 📂 Project Structure

```text
SecureScan/
│
├── app/
│   ├── api/
│   │   └── scan/
│   ├── dashboard/
│   ├── layout.tsx
│   └── page.tsx
│
├── components/
│   ├── scanner/
│   │   └── ScannerForm.tsx
│   └── logout-button.tsx
│
├── lib/
│   ├── scanner/
│   │   ├── certificate-validator.ts
│   │   ├── dns-validator.ts
│   │   ├── domain-validator.ts
│   │   ├── http-headers-scanner.ts
│   │   ├── https-connection.ts
│   │   ├── pqc-scanner.ts
│   │   ├── risk-score.ts
│   │   ├── secure-fetch.ts
│   │   └── tls-scanner.ts
│   │
│   └── pdf/
│       └── generate-security-report.ts
│
├── package.json
└── README.md
```

---

## ⚙️ Installation & Setup

### 1. Clone the Repository

```bash
git clone https://github.com/mayankpandey131/SecureScan.git
```

### 2. Navigate to Project Directory

```bash
cd SecureScan
```

### 3. Install Dependencies

```bash
npm install
```

### 4. Configure Environment Variables

Create a `.env` file in the root directory and configure the environment variables required by the application.

Never expose sensitive credentials or upload your `.env` file to GitHub.

### 5. Run the Development Server

```bash
npm run dev
```

### 6. Open the Application

Visit:

```text
http://localhost:3000
```

---

## 🔍 Security Scanning Modules

| Module | Responsibility |
|---|---|
| Certificate Validator | Validates SSL/TLS certificates |
| DNS Validator | Performs DNS security checks |
| Domain Validator | Performs domain validation |
| HTTPS Scanner | Checks HTTPS connection security |
| HTTP Headers Scanner | Evaluates HTTP security headers |
| TLS Scanner | Performs TLS-related security checks |
| PQC Scanner | Performs post-quantum cryptography-related checks |
| Risk Score | Evaluates security findings |
| Secure Fetch | Handles remote website requests |
| PDF Generator | Generates security assessment reports |

---

## 🧪 Testing

The project includes dedicated test files for multiple scanner modules.

Test coverage includes:

- Certificate Validator
- DNS Validator
- Domain Validator
- HTTPS Connection
- TLS Scanner
- PQC Scanner
- Risk Scoring
- Secure Fetch

Run the test command configured in `package.json`.

---

## 🔐 Security & Responsible Usage

SecureScan is intended for educational purposes and authorized website security assessments.

- Only scan websites that you own or have explicit permission to assess.
- Do not perform unauthorized security testing.
- Keep sensitive configuration and credentials private.
- Follow responsible cybersecurity practices.

---

## 👨‍💻 Developer

**Mayank Pandey**

GitHub: [@mayankpandey131](https://github.com/mayankpandey131)

Project Repository: [SecureScan](https://github.com/mayankpandey131/SecureScan)

---

⭐ If you find SecureScan interesting, consider giving this repository a star!

**Built with TypeScript, Next.js and a focus on website security.**