
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { validateDNS } from "./dns-validator";

describe("DNS Validator", () => {
  it("rejects localhost", async () => {
    const result = await validateDNS("localhost");

    assert.equal(result.success, false);
  });

  it("rejects a private IP address as hostname", async () => {
    const result = await validateDNS("192.168.1.1");

    assert.equal(result.success, false);
  });

  it("resolves a public domain", async () => {
    const result = await validateDNS("google.com");

    assert.equal(result.success, true);

    if (result.success) {
      assert.ok(result.addresses.length > 0);

      for (const record of result.addresses) {
        assert.ok(
          record.family === 4 || record.family === 6
        );
      }
    }
  });
});
