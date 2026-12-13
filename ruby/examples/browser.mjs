import { chromium } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

const password = randomUUID();
const child = spawn("bundle", ["exec", "ruby", "examples/app-with-own-auth/run.rb"], {
  cwd: "../ruby", env: { ...process.env, NOTES_PASSWORD: password, PORT: "0" },
  stdio: ["ignore", "pipe", "inherit"],
});
let browser;
try {
  const output = createInterface({ input: child.stdout });
  const { value: origin } = await output[Symbol.asyncIterator]().next();
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(origin)) throw Error("Example did not start");
  browser = await chromium.launch({ executablePath: process.env.CHROME_BIN });
  const page = await browser.newPage();
  page.setDefaultTimeout(8000);
  await page.goto(origin);
  await page.getByText("Signed out").waitFor();
  await page.getByRole("link", { name: "Sign in" }).click();
  await page.getByLabel("Username").fill("alex");
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button").click();
  await page.getByText("Replace the kitchen tap").waitFor();
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.getByText("Signed out").waitFor();
  console.log("Browser sign-in, protected notes and logout passed");
} finally {
  child.kill();
  await browser?.close();
}
