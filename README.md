# 🛡️ SecureScan

### Web-Based Website Security Scanning & Risk Assessment Platform

SecureScan is a web-based security scanning platform designed to analyze website security configurations, identify potential vulnerabilities, and evaluate security risks through multiple scanning modules.

It provides a centralized dashboard to perform security checks and generate security reports, helping users understand the security posture of their websites.

---

## 🚀 Features

- **Certificate Validation:** Checks SSL/TLS certificate validity, expiration dates, and hostname validation.
- **DNS Validation:** Performs DNS-related security checks.
- **Domain Validation:** Validates domain-related security configurations.
- **HTTPS Connection Scanner:** Analyzes HTTPS connection security.
- **TLS Scanner:** Evaluates TLS connection security.
- **HTTP Security Headers:** Scans website HTTP security headers.
- **Post-Quantum Cryptography (PQC) Scanner:** Includes checks related to post-quantum cryptography.
- **Risk Assessment:** Evaluates security findings through a risk-scoring module.
- **Secure Fetch:** Provides a dedicated secure-fetch module for handling remote requests.
- **Security Report Generation:** Generates security reports in PDF format.
- **Authentication:** Provides login and registration functionality.
- **Dashboard:** Centralized interface for accessing scanning functionality.

---

## 🛠️ Tech Stack

| Technology | Purpose |
|---|---|
| Next.js | Frontend and application framework |
| React.js | User interface |
| TypeScript | Type-safe development |
| Node.js | Runtime environment |
| Better Auth | Authentication |
| PDF Generation | Security report generation |

---

## 🏗️ Project Structure

```text
SecureScan/
│
├── app/
│   ├── api/
│   │   ├── auth/
│   │   └── scan/
│   ├── dashboard/
│   ├── login/
│   ├── register/
│   ├── layout.tsx
│   └── page.tsx
│
├── components/
│   ├── logout-button.tsx
│   └── scanner/
│       └── ScannerForm.tsx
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
│   ├── pdf/
│   │   └── generate-security-report.ts
│
│
├── package.json
└── README.md
```

---

## ⚙️ Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/mayankpandey131/SecureScan.git
```

### 2. Navigate to the project directory

```bash
cd SecureScan
```

### 3. Install dependencies

```bash
npm install
```

### 4. Configure environment variables

Create a `.env` file in the root directory and configure the database connection and authentication secrets required by the project.

Do not commit your `.env` file or expose any private credentials.



### 6. Start the development server

```bash
npm run dev
```

### 7. Open the application

Visit:

```text
http://localhost:3000
```

---

## 🔍 Security Scanning Modules

SecureScan organizes its scanning functionality into dedicated modules:

1. Certificate Validator
2. DNS Validator
3. Domain Validator
4. HTTPS Connection Scanner
5. HTTP Security Headers Scanner
6. TLS Scanner
7. Post-Quantum Cryptography Scanner
8. Risk Scoring Module
9. Secure Fetch Module

---

## 🧪 Testing

The project includes test files for multiple scanner modules.

Run the project's configured test command using the npm scripts defined in `package.json`.

---

## 🔐 Security Disclaimer

SecureScan is intended for authorized security assessment and educational purposes.

Only scan websites and domains that you own or have explicit permission to test.

Do not use the platform to perform unauthorized security assessments.

---

## 👨‍💻 Developer

**Mayank Pandey**

- GitHub: [@mayankpandey131](https://github.com/mayankpandey131)
- Project Repository: [SecureScan](https://github.com/mayankpandey131/SecureScan)

---

⭐ If you find this project interesting, consider giving the repository a star!
