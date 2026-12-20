
const https = require("node:https");
const fs = require("node:fs");
const path = require("node:path");

const tls = require("node:tls");

const password = "SecureScanTest123!";
const certificateFolder = path.join(__dirname, "tls-test-certs");

const certificateFiles = {
  valid: "valid.pfx",
  expired: "expired.pfx",
  future: "future.pfx",
};

function loadCertificate(name) {
  const file = certificateFiles[name];

  if (!file) {
    throw new Error("Unknown certificate type.");
  }

  return {
    pfx: fs.readFileSync(
      path.join(certificateFolder, file)
    ),
    passphrase: password,
  };
}

function startServer(name, port) {
  const credentials = loadCertificate(name);

  const server = https.createServer(
    {
      ...credentials,
      minVersion: "TLSv1.2",
    },
    (request, response) => {
      response.writeHead(200, {
        "Content-Type": "application/json",
      });

      response.end(
        JSON.stringify({
          success: true,
          certificate: name,
          message: "Local TLS test server is running.",
        })
      );
    }
  );

  server.on("tlsClientError", (error) => {
    console.log(`[${name}] TLS client error:`, error.message);
  });

  server.listen(port, "127.0.0.1", () => {
    console.log(
      `${name} TLS server listening on 127.0.0.1:${port}`
    );
  });
}

startServer("valid", 8443);
startServer("expired", 8444);
startServer("future", 8445);
