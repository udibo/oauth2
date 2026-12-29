/**
 * The browser entry `pending-submit.e2e.ts` bundles: renders the drop-in form
 * named by `?form=` with an `onSubmit` that stays pending until the test calls
 * `pendingSubmit.release()`. `pendingSubmit.calls` counts `onSubmit` calls and
 * `pendingSubmit.submits` every `submit` event a form dispatched.
 *
 * @module
 */

import { createRoot } from "react-dom/client";

import { renderForm } from "./_test_forms.tsx";
import type { AuthFormResult } from "./types.ts";

const pendingSubmit = {
  calls: 0,
  submits: 0,
  release: (): void => {},
};

function onSubmit(): Promise<AuthFormResult> {
  pendingSubmit.calls++;
  return new Promise((resolve) => {
    pendingSubmit.release = () => resolve({ error: "Try again." });
  });
}

const name = new URLSearchParams(location.search).get("form") ?? "";
const form = renderForm(name, onSubmit);
Object.assign(globalThis, { pendingSubmit });
document.addEventListener("submit", () => pendingSubmit.submits++, true);
createRoot(document.getElementById("root")!).render(form);
