import { fileURLToPath } from "node:url";

// Exercise the repository contract directly. Consumers of the source adapter
// resolve the same entry point from their installed TypeScript package.
export default {
  resolve: {
    alias: {
      "@udibo/oauth2/testing/contract": fileURLToPath(
        new URL("../typescript/src/testing/contract/tenant.ts", import.meta.url),
      ),
    },
  },
};
