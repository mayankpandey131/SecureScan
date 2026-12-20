
const fs = require("node:fs");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");

// Generate a temporary private key and certificate request.
const { privateKey, publicKey } = crypto.generateKeyPairSync(
  "rsa",
  {
    modulusLength: 2048,
    publicKeyEncoding: {
      type: "spki",
      format: "pem",
    },
    privateKeyEncoding: {
      type: "pkcs8",
      format: "pem",
    },
  }
);

// Save private key for local testing.
fs.writeFileSync("test-key.pem", privateKey);

// Save public key for inspection.
fs.writeFileSync("test-public-key.pem", publicKey);

console.log("Test key pair generated.");
console.log(
  "A certificate must still be generated and signed before HTTPS testing."
);
