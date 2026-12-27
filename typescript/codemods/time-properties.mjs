// Run with TypeScript 6 installed, before upgrading @udibo/oauth2.
// node time-properties.mjs path/to/tsconfig.json [--write]
// Review stored data, dynamic keys, projections, spreads and untyped uses by hand.
import ts from "typescript";
if (typeof ts.createProgram !== "function")
  throw new Error("Use TypeScript 6 to run this migration.");
import { readFileSync, writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
const config = resolve(process.argv[2] ?? "tsconfig.json");
const project = dirname(config);
const read = ts.readConfigFile(config, ts.sys.readFile);
if (read.error) throw new Error(String(read.error.messageText));
const options = ts.parseJsonConfigFileContent(read.config, ts.sys, project);
const program = ts.createProgram(options.fileNames, options.options);
const checker = program.getTypeChecker();
const seconds = new Set([
  "accessTokenLifetime",
  "refreshTokenLifetime",
  "refreshTokenMaxLifetime",
  "sessionExpiresIn",
  "interval",
  "lifetime",
  "maxAge",
]);
const ms = new Set([
  "createdAt",
  "updatedAt",
  "expiresAt",
  "accessTokenExpiresAt",
  "resetAt",
  "consumedAt",
  "lockedUntil",
]);
function target(declaration) {
  if (
    !ts.isPropertySignature(declaration) &&
    !ts.isPropertyDeclaration(declaration)
  )
    return false;
  const file = declaration.getSourceFile().fileName;
  const stem = file.replaceAll("\\", "/").split("/@udibo/oauth2/dist/")[1];
  if (!stem || !declaration.type?.getText().includes("number")) return false;
  const owner = declaration.parent.name?.text;
  if (owner?.startsWith("Stored")) return false;
  if (stem.startsWith("adapters/")) return owner === "SessionData";
  if (stem.startsWith("models/"))
    return owner === "AuthenticationRequest" || owner === "DeviceAuthorization";
  if (stem.startsWith("testing/"))
    return /Memory(AuthorizationCode|DeviceAuthorization)Service/.test(
      owner ?? "",
    );
  return (
    /^(client|react|identity|server\/services)\//.test(stem) &&
    !stem.includes(".test.")
  );
}
function matches(sym) {
  const declarations =
    sym &&
    checker.getRootSymbols(sym).flatMap((root) => root.getDeclarations() ?? []);
  return !!declarations?.length && declarations.every(target);
}
let total = 0;
for (const file of program.getSourceFiles()) {
  if (
    file.isDeclarationFile ||
    file.fileName.includes("/node_modules/") ||
    !file.fileName.startsWith(project + "/")
  )
    continue;
  const edits = [];
  function visit(node) {
    if (
      ts.isIdentifier(node) &&
      (seconds.has(node.text) || ms.has(node.text))
    ) {
      const parent = node.parent;
      const name = node.text;
      let replacement = name + (seconds.has(name) ? "Seconds" : "Ms");
      if (
        ts.isObjectLiteralExpression(parent.parent) &&
        parent.name === node &&
        parent.parent.properties.some((p) => {
          if (ts.isSpreadAssignment(p)) {
            const type = checker.getTypeAtLocation(p.expression);
            return (
              type.isUnion() ||
              !(type.flags & ts.TypeFlags.Object) ||
              !!type.getStringIndexType() ||
              !!type.getProperty(replacement)
            );
          }
          return (
            p.name &&
            (ts.isComputedPropertyName(p.name) || p.name.text === replacement)
          );
        })
      ) {
        console.warn("Review conflicting keys in " + file.fileName);
        return;
      }
      let symbol = checker.getSymbolAtLocation(node);
      if (
        (ts.isPropertyAssignment(parent) ||
          ts.isShorthandPropertyAssignment(parent)) &&
        parent.name === node
      ) {
        symbol = checker
          .getContextualType(parent.parent)
          ?.getNonNullableType()
          .getProperty(name);
        if (ts.isShorthandPropertyAssignment(parent))
          replacement += ": " + name;
      } else if (
        ts.isBindingElement(parent) &&
        !parent.dotDotDotToken &&
        (parent.propertyName ?? parent.name) === node
      ) {
        symbol = checker.getTypeAtLocation(parent.parent).getProperty(name);
        if (!parent.propertyName) replacement += ": " + name;
      } else if (
        !(ts.isPropertyAccessExpression(parent) && parent.name === node) &&
        !target(parent)
      ) {
        return;
      }
      if (matches(symbol)) edits.push([node.getStart(), node.end, replacement]);
    }
    ts.forEachChild(node, visit);
  }
  visit(file);
  if (!edits.length) continue;
  const source = readFileSync(file.fileName, "utf8");
  const bom = source.startsWith("\uFEFF") ? "\uFEFF" : "";
  let out = file.text;
  if (bom + out !== source)
    throw new Error("File changed during rewrite: " + file.fileName);
  for (const [start, end, text] of edits.reverse())
    out = out.slice(0, start) + text + out.slice(end);
  console.log(file.fileName, edits.length);
  total += edits.length;
  if (process.argv.includes("--write")) writeFileSync(file.fileName, bom + out);
}
console.log("properties", total);
