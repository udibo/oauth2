// A small TypeScript tokenizer for the codemods: enough to find identifiers,
// punctuation and balanced brackets while skipping strings, template
// literals, comments and regular expressions. It has no dependencies, so a
// codemod runs in any project without installing a parser.

const PUNCT = [
  "...",
  "===",
  "!==",
  "=>",
  "?.",
  "??",
  "==",
  "!=",
  "&&",
  "||",
  "<=",
  ">=",
  "++",
  "--",
];

const REGEX_AFTER_WORDS = new Set([
  "return",
  "typeof",
  "instanceof",
  "in",
  "of",
  "new",
  "delete",
  "void",
  "throw",
  "case",
  "do",
  "else",
  "yield",
  "await",
]);

/**
 * @typedef {{ type: "id" | "punct" | "str" | "tpl" | "num" | "regex" | "comment" | "ws", text: string, start: number, end: number }} Token
 */

/** @returns {Token[]} */
export function tokenize(src) {
  const tokens = [];
  let i = 0;
  let lastSignificant;
  const push = (type, start, end) => {
    const token = { type, text: src.slice(start, end), start, end };
    tokens.push(token);
    if (type !== "ws" && type !== "comment") lastSignificant = token;
  };
  const regexAllowed = () => {
    if (!lastSignificant) return true;
    if (lastSignificant.type === "id") {
      return REGEX_AFTER_WORDS.has(lastSignificant.text);
    }
    if (lastSignificant.type === "punct") {
      return ![")", "]", "}"].includes(lastSignificant.text);
    }
    return false;
  };
  while (i < src.length) {
    const c = src[i];
    const start = i;
    if (/\s/.test(c)) {
      while (i < src.length && /\s/.test(src[i])) i++;
      push("ws", start, i);
    } else if (c === "/" && src[i + 1] === "/") {
      while (i < src.length && src[i] !== "\n") i++;
      push("comment", start, i);
    } else if (c === "/" && src[i + 1] === "*") {
      const close = src.indexOf("*/", i + 2);
      i = close === -1 ? src.length : close + 2;
      push("comment", start, i);
    } else if (c === '"' || c === "'") {
      i++;
      while (i < src.length && src[i] !== c && src[i] !== "\n") {
        i += src[i] === "\\" ? 2 : 1;
      }
      i++;
      push("str", start, i);
    } else if (c === "`") {
      i = skipTemplate(src, i);
      push("tpl", start, i);
    } else if (c === "/" && regexAllowed()) {
      i++;
      let inClass = false;
      while (i < src.length && src[i] !== "\n") {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === "[") inClass = true;
        else if (src[i] === "]") inClass = false;
        else if (src[i] === "/" && !inClass) break;
        i++;
      }
      i++;
      while (i < src.length && /[a-z]/i.test(src[i])) i++;
      push("regex", start, i);
    } else if (/[A-Za-z_$#]/.test(c)) {
      i++;
      while (i < src.length && /[\w$]/.test(src[i])) i++;
      push("id", start, i);
    } else if (/[0-9]/.test(c)) {
      i++;
      while (i < src.length && /[\w.]/.test(src[i])) i++;
      push("num", start, i);
    } else {
      const multi = PUNCT.find((p) => src.startsWith(p, i));
      i += multi ? multi.length : 1;
      push("punct", start, i);
    }
  }
  return tokens;
}

function skipTemplate(src, i) {
  i++;
  while (i < src.length && src[i] !== "`") {
    if (src[i] === "\\") {
      i += 2;
    } else if (src[i] === "$" && src[i + 1] === "{") {
      i += 2;
      let depth = 1;
      while (i < src.length && depth > 0) {
        if (src[i] === "`") i = skipTemplate(src, i);
        else {
          if (src[i] === "{") depth++;
          else if (src[i] === "}") depth--;
          else if (src[i] === '"' || src[i] === "'") {
            const q = src[i++];
            while (i < src.length && src[i] !== q) i += src[i] === "\\" ? 2 : 1;
          }
          i++;
        }
      }
    } else {
      i++;
    }
  }
  return i + 1;
}

/** Index of the next token after `index` that is not whitespace or a comment. */
export function next(tokens, index) {
  let i = index + 1;
  while (
    i < tokens.length &&
    (tokens[i].type === "ws" || tokens[i].type === "comment")
  )
    i++;
  return i;
}

/** Index of the previous token before `index` that is not whitespace or a comment. */
export function previous(tokens, index) {
  let i = index - 1;
  while (i >= 0 && (tokens[i].type === "ws" || tokens[i].type === "comment"))
    i--;
  return i;
}

const OPEN = { "<": ">", "(": ")", "[": "]", "{": "}" };

/**
 * Given the index of an opening `<`, `(`, `[` or `{`, returns the index of
 * its closing token, or -1. Inside `<…>` only `>` closes; a type argument
 * list is assumed, so `=>` (one token) never closes it.
 */
export function matching(tokens, open) {
  const stack = [OPEN[tokens[open].text]];
  for (let i = open + 1; i < tokens.length; i++) {
    const { type, text } = tokens[i];
    if (type !== "punct") continue;
    if (text in OPEN) {
      stack.push(OPEN[text]);
    } else if (text === stack.at(-1)) {
      stack.pop();
      if (stack.length === 0) return i;
    } else if (
      [")", "]", "}"].includes(text) ||
      (text === ";" && stack.at(-1) === ">")
    ) {
      return -1;
    }
  }
  return -1;
}

/**
 * Splits the tokens strictly between `open` and `close` at top-level commas,
 * returning each piece's source span.
 */
export function splitArguments(tokens, open, close) {
  const pieces = [];
  let start = open + 1;
  for (let i = open + 1; i < close; i++) {
    const { type, text } = tokens[i];
    if (type === "punct" && text in OPEN) {
      i = matching(tokens, i);
      if (i === -1) return undefined;
    } else if (type === "punct" && text === ",") {
      pieces.push([start, i]);
      start = i + 1;
    }
  }
  pieces.push([start, close]);
  return pieces
    .map(([a, b]) =>
      a < b ? { start: tokens[a].start, end: tokens[b - 1].end } : undefined,
    )
    .filter((piece) => piece !== undefined);
}
