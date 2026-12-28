/**
 * Build-time docs changelog: content/docs/project/changelog.mdx is rendered
 * from the repository CHANGELOG.md on every build, so the docs page cannot
 * fall behind the release notes again (it stopped at 0.4.3 before).
 * MDX treats `{`, `}` and `<` as syntax, so they are escaped outside code.
 */
import { existsSync, readFileSync, writeFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const SOURCE = join(root, "..", "CHANGELOG.md");

export function toMdx(markdown) {
  let fenced = false;
  const body = markdown.split("\n").map((line) => {
    if (/^\s*(```|~~~)/.test(line)) {
      fenced = !fenced;
      return line;
    }
    if (fenced) return line;
    // Even segments are outside inline code spans.
    return line.split("`").map((part, i) => (i % 2 ? part : part
      .replace(/[{}]/g, (c) => "\\" + c)
      .replace(/</g, "&lt;"))).join("`");
  });
  return [
    "---",
    "title: Changelog",
    "description: All notable changes to Attestix documented in Keep a Changelog format.",
    "---",
    "",
    "{/* Generated from CHANGELOG.md by scripts/generate-changelog.mjs on every build. Edit CHANGELOG.md. */}",
    "",
    ...body,
  ].join("\n").replace(/\n*$/, "\n");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (existsSync(SOURCE)) {
    const source = readFileSync(SOURCE, "utf8").replace(/\r\n/g, "\n");
    writeFileSync(join(root, "content", "docs", "project", "changelog.mdx"), toMdx(source));
  } else {
    // Built from website/ alone: keep the committed copy.
    console.warn("generate-changelog: ../CHANGELOG.md not found, keeping the committed page");
  }
}
