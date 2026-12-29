/**
 * The server-rendered pages `native-submit.e2e.ts` serves: each drop-in form
 * rendered to HTML with no `action`, no `method` and no script, as a page
 * looks before its bundle loads.
 *
 * @module
 */

import { renderToString } from "react-dom/server";

import { renderForm } from "./_test_forms.tsx";

/** The full HTML document for the drop-in form called `name`. */
export function renderPage(name: string): string {
  return (
    '<!doctype html><html lang="en"><body>' +
    renderToString(renderForm(name, () => {})) +
    "</body></html>"
  );
}
