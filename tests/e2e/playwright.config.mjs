// Browser tests. The server is started by the test itself (see keyholder.spec.mjs), so its log can be scanned
// for leaked codes and tokens afterwards.
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: ".",
  testMatch: /.*\.spec\.mjs/,
  timeout: 90_000,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: { browserName: "chromium", trace: "off" },
});
