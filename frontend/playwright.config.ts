// Browser end-to-end tests: the real UI against the real API on a freshly migrated and seeded
// SQLite database. Offline, like the demo. Run: npm run e2e  (CI runs it on every push).
import { defineConfig, devices } from "@playwright/test";

const API_PORT = 8011;
const UI_PORT = 5181;
const PYTHON = process.env.PYTHON ?? "python";
const DB = process.env.JACKAL_E2E_DB ?? "/tmp/jackal-e2e.db";

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1, // one seeded database, and some tests change it (kill switch)
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: `http://127.0.0.1:${UI_PORT}`,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      // Fresh database every run: migrate (the real migrations, not create_all), seed, serve.
      command:
        `rm -f ${DB} && cd ../backend && ${PYTHON} -m alembic upgrade head && ` +
        `${PYTHON} ../scripts/seed.py && ${PYTHON} -m uvicorn app.main:app --port ${API_PORT}`,
      url: `http://127.0.0.1:${API_PORT}/health/ready`,
      env: { JACKAL_DATABASE_URL: `sqlite:///${DB}` },
      reuseExistingServer: false,
      timeout: 120_000,
    },
    {
      command: `npx vite --port ${UI_PORT} --strictPort --host 127.0.0.1`,
      url: `http://127.0.0.1:${UI_PORT}`,
      env: { VITE_API_PROXY: `http://127.0.0.1:${API_PORT}` },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
