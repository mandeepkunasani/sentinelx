import { defineConfig } from "@playwright/test";

// Expects the API on :8000 (with `python -m app.demo` data) and Vite on :5173.
export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "http://localhost:5173",
    viewport: { width: 1440, height: 900 },
    channel: process.env.PW_CHANNEL ?? undefined,
    screenshot: "only-on-failure",
  },
  reporter: [["list"]],
});
