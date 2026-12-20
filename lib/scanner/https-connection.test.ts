
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { requestPinnedHttps } from "./https-connection";

const localUrl = (path: string) =>
  new URL(`https://localhost${path}`);

const localHostname = "localhost";
const localIp = "127.0.0.1";
const localFamily = 4;

describe("Pinned HTTPS Connection", () => {
  it("connects to the pinned IP and verifies TLS hostname", async () => {
    const response = await requestPinnedHttps(
      localUrl("/"),
      localHostname,
      localIp,
      localFamily
    );

    assert.equal(response.statusCode, 200);

    assert.match(
      response.body,
      /SecureScan local HTTPS test successful/
    );

    assert.ok(
      response.connectedIp === "127.0.0.1" ||
      response.connectedIp === "::ffff:127.0.0.1"
    );

    console.log("Actual connected IP:", response.connectedIp);
  });

  it("rejects a certificate with a hostname mismatch", async () => {
    await assert.rejects(
      requestPinnedHttps(
        new URL("https://127.0.0.1/"),
        "127.0.0.1",
        localIp,
        localFamily
      )
    );
  });

  it("rejects an invalid pinned IP", async () => {
    await assert.rejects(
      requestPinnedHttps(
        localUrl("/"),
        localHostname,
        "not-an-ip",
        localFamily
      ),
      /Invalid pinned IP address/
    );
  });

  it("rejects a response exceeding the size limit", async () => {
    await assert.rejects(
      requestPinnedHttps(
        localUrl("/large"),
        localHostname,
        localIp,
        localFamily,
        {
          maxResponseSizeBytes: 500,
        }
      ),
      /Response exceeds the allowed size/
    );
  });

  it("times out when the server responds too slowly", async () => {
    await assert.rejects(
      requestPinnedHttps(
        localUrl("/slow"),
        localHostname,
        localIp,
        localFamily,
        {
          timeoutMs: 300,
        }
      ),
      /Request timed out/
    );
  });

  it("handles an aborted response", async () => {
    await assert.rejects(
      requestPinnedHttps(
        localUrl("/abort"),
        localHostname,
        localIp,
        localFamily
      )
    );
  });
});
