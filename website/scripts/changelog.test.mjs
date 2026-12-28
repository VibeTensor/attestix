import { test } from "node:test";
import assert from "node:assert/strict";
import { toMdx } from "./generate-changelog.mjs";

test("escapes MDX syntax outside code only", () => {
  const out = toMdx("a {b} <c> `{d} <e>`\n```\n{f} <g>\n```\n");
  assert.match(out, /a \\\{b\\\} &lt;c> `\{d\} <e>`/);
  assert.match(out, /\n\{f\} <g>\n/);
});
