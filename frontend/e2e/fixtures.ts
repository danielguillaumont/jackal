import { expect, test as base, type Page } from "@playwright/test";

export type Role = "lead" | "operator" | "observer";

/** Sign in through the real login form with a seeded demo account. */
export async function signIn(page: Page, role: Role = "lead"): Promise<void> {
  await page.goto("/");
  await page.getByLabel("Email").fill(`${role}@jackal.local`);
  await page.getByLabel("Password").fill("jackal-demo");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("link", { name: /Commission/ })).toBeVisible();
}

/** Every test fails on an uncaught page error or a server error from the API. */
export const test = base.extend<{ watch: { errors: string[] } }>({
  watch: [
    async ({ page }, use) => {
      const errors: string[] = [];
      page.on("pageerror", (err) => errors.push(`page error: ${err.message}`));
      page.on("response", (res) => {
        if (res.url().includes("/api/") && res.status() >= 500) {
          errors.push(`${res.status()} from ${res.request().method()} ${res.url()}`);
        }
      });
      await use({ errors });
      expect(errors, "no page errors or API 5xx during the test").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };
