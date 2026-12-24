// Runs after `next build`: adds redirects from the URLs of the previous site,
// then fails if an internal link or anchor is broken, in the export or in README.md.
import {
  existsSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { basePath, siteUrl } from "../src/lib/shared";

const out = fileURLToPath(new URL("../out", import.meta.url));

// The mdBook site, up to December 2026.
const redirects: Record<string, string> = {
  "getting-started": "docs/quick-start",
  "using-secrets": "docs/guides/use-secrets",
  owners: "docs/guides/owners",
  recovery: "docs/guides/recovery",
  migrating: "docs/guides/migrate",
  comparison: "docs/concepts/comparison",
  design: "docs/concepts/design",
  options: "docs/reference/options",
  commands: "docs/reference/commands",
};

for (const [from, to] of Object.entries(redirects)) {
  if (!existsSync(join(out, to, "index.html"))) {
    throw new Error(`Redirect ${from} points to a missing page: ${to}`);
  }
  const url = `${basePath}/${to}/`;
  writeFileSync(
    join(out, `${from}.html`),
    `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Moved</title>
<link rel="canonical" href="${siteUrl}/${to}/">
<script>location.replace(${JSON.stringify(url)} + location.hash)</script>
<meta http-equiv="refresh" content="0; url=${url}">
<p>This page moved to <a href="${url}">${url}</a>.</p>
</html>
`,
  );
}

const pages = readdirSync(out, { recursive: true, encoding: "utf8" }).filter(
  (file) => file.endsWith(".html"),
);
const html = new Map(
  pages.map((page) => [page, readFileSync(join(out, page), "utf8")]),
);

function isBroken(href: string, base: URL) {
  const url = new URL(href.replaceAll("&amp;", "&"), base);
  if (url.origin !== base.origin) return false;
  if (!url.pathname.startsWith(`${basePath}/`)) return true;
  const path = decodeURI(url.pathname.slice(basePath.length + 1));
  const text = html.get(
    path === "" || path.endsWith("/") ? `${path}index.html` : path,
  );
  if (text === undefined) return !existsSync(join(out, path));
  const anchor = decodeURIComponent(url.hash.slice(1));
  return anchor !== "" && !text.includes(`id="${anchor}"`);
}

const broken: string[] = [];
for (const [page, text] of html) {
  const base = new URL(page.replace(/index\.html$/, ""), `${siteUrl}/`);
  for (const [, href] of text.matchAll(/<a\b[^>]*?\shref="([^"]*)"/g)) {
    if (href !== undefined && isBroken(href, base)) {
      broken.push(`${page}: ${href}`);
    }
  }
}

const readme = readFileSync(
  fileURLToPath(new URL("../../README.md", import.meta.url)),
  "utf8",
);
for (const [href] of readme.matchAll(
  new RegExp(`${siteUrl}/[^)"\\s]*`, "g"),
)) {
  if (isBroken(href, new URL(`${siteUrl}/`))) broken.push(`README.md: ${href}`);
}

if (broken.length > 0) {
  throw new Error(`Broken links:\n${[...new Set(broken)].join("\n")}`);
}
console.log(`Checked the links of ${pages.length} pages and README.md.`);
