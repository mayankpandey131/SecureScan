
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  canFollowRedirect,
  validateRedirectTarget,
} from "./secure-fetch";

describe("Secure Fetch Security Rules", () => {
  it("allows a valid HTTPS redirect on the same host", () => {
    const result = validateRedirectTarget(
      "https://example.com/new-page",
      "https://example.com"
    );

    assert.equal(result.success, true);

    if (result.success) {
      assert.equal(result.url, "https://example.com/new-page");
    }
  });

  it("allows relative HTTPS redirects", () => {
    const result = validateRedirectTarget(
      "/security",
      "https://example.com"
    );

    assert.equal(result.success, true);
  });

  it("rejects HTTP downgrade redirects", () => {
    const result = validateRedirectTarget(
      "http://example.com",
      "https://example.com"
    );

    assert.equal(result.success, false);
  });

  it("rejects invalid redirect URLs", () => {
    const result = validateRedirectTarget(
      "https://",
      "https://example.com"
    );

    assert.equal(result.success, false);
  });

  it("rejects credentials in redirect URLs", () => {
    const result = validateRedirectTarget(
      "https://user:password@example.com",
      "https://example.com"
    );

    assert.equal(result.success, false);
  });

  it("rejects non-standard HTTPS ports", () => {
    const result = validateRedirectTarget(
      "https://example.com:8443",
      "https://example.com"
    );

    assert.equal(result.success, false);
  });

  it("allows valid cross-domain HTTPS redirects", () => {
    const result = validateRedirectTarget(
      "https://www.google.com/",
      "https://example.com/"
    );

    assert.equal(result.success, true);

    if (result.success) {
      assert.equal(result.url, "https://www.google.com/");
    }
  });

  it("rejects redirects to localhost", () => {
    const result = validateRedirectTarget(
      "https://localhost/",
      "https://example.com/"
    );

    assert.equal(result.success, false);
  });

  it("rejects redirects to private IP addresses", () => {
    const result = validateRedirectTarget(
      "https://192.168.1.1/",
      "https://example.com/"
    );

    assert.equal(result.success, false);
  });

  it("allows redirects below the limit", () => {
    assert.equal(canFollowRedirect(0), true);
    assert.equal(canFollowRedirect(4), true);
  });

  it("rejects redirects at the maximum limit", () => {
    assert.equal(canFollowRedirect(5), false);
  });

  it("rejects negative redirect counts", () => {
    assert.equal(canFollowRedirect(-1), false);
  });
});
