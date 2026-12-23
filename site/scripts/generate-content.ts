// Writes the pages that have their source elsewhere: documents of the repository
// and the two references made from the code. Git ignores all of them.
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import { repoUrl } from "../src/lib/shared";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));

function writePage(
  path: string,
  page: { title: string; description: string; editPath: string; body: string },
) {
  const target = join(repoRoot, "site/content/docs", path);
  mkdirSync(dirname(target), { recursive: true });
  const { body, ...frontmatter } = page;
  const header = Object.entries(frontmatter).map(
    ([key, value]) => `${key}: ${JSON.stringify(value)}`,
  );
  writeFileSync(target, ["---", ...header, "---", "", body].join("\n"));
}

const rootDocuments = [
  {
    from: "SECURITY.md",
    to: "concepts/security.md",
    title: "Security",
    description: "What nix-seal protects, what it does not, and how to report.",
  },
  {
    from: "docs/design.md",
    to: "concepts/design.md",
    title: "Design",
    description: "The formats, the trust model and the reasons for them.",
  },
  {
    from: "CONTRIBUTING.md",
    to: "project/contributing.md",
    title: "Contributing",
    description: "Set up a checkout, run the checks and open a pull request.",
  },
  {
    from: "CHANGELOG.md",
    to: "project/changelog.md",
    title: "Changelog",
    description: "What changed in each version.",
  },
];

/** Links that work in the repository must also work on the site. */
function rewriteLinks(body: string, from: string, to: string) {
  return body.replaceAll(
    /\]\((?![a-z]+:|#)([^)#\s]+)(#[^)\s]*)?\)/g,
    (_, path: string, hash = "") => {
      const file = posix.join(posix.dirname(from), path);
      const published =
        rootDocuments.find((document) => document.from === file)?.to ??
        (file.startsWith("site/content/docs/")
          ? file.slice("site/content/docs/".length)
          : undefined);
      if (published === undefined) return `](${repoUrl}/blob/main/${file}${hash})`;
      const link = posix.relative(posix.dirname(to), published);
      return `](${link.startsWith(".") ? link : `./${link}`}${hash})`;
    },
  );
}

for (const { from, to, title, description } of rootDocuments) {
  const body = readFileSync(join(repoRoot, from), "utf8").replace(
    /^#\s+.*\n+/,
    "",
  );
  writePage(to, {
    title,
    description,
    editPath: from,
    body: rewriteLinks(body, from, to),
  });
}

mkdirSync(join(repoRoot, "site/public"), { recursive: true });
for (const asset of [".github/assets/logo.svg", "docs/assets/demo.gif"]) {
  cpSync(join(repoRoot, asset), join(repoRoot, "site/public", posix.basename(asset)));
}

function readData(name: string) {
  const file = join(repoRoot, "site/data", name);
  if (!existsSync(file)) {
    throw new Error(
      `Missing site/data/${name}. Run: nix build .#docs-data -o site/data`,
    );
  }
  return readFileSync(file, "utf8");
}

writePage("reference/commands.md", {
  title: "Commands",
  description: "The help of every command, as the program prints it.",
  editPath: "crates/nix-seal/src/args.rs",
  body: readData("commands.md"),
});

// --- Options reference -----------------------------------------------------

type Text = { _type: string; text: string };
type Option = {
  default?: Text;
  description: string;
  example?: Text;
  readOnly: boolean;
  type: string;
};

const options: Record<string, Option> = JSON.parse(readData("options.json"));

const readableTypes: [RegExp, string][] = [
  [/string matching the pattern \[0-9a-f\]\{128\}/, "SHA-512 fingerprint"],
  [/string matching the pattern 0\[0-7\]\{3\}/, "file mode"],
  [/string matching the pattern \[\^\[:space:\]\]\+/, "unit name"],
  [/string matching the pattern \/\.\+/, "absolute path, as a string"],
  [/string matching the pattern \[a-z0-9\].*$/, "target name"],
  [/\(optionally newline-terminated\) single-line string/, "single-line string"],
];

const escape = (text: string) => text.replaceAll("<", String.raw`\<`);

function renderText(value: Text) {
  if (value["_type"] === "literalMD") return value.text;
  return `\`${value.text.replaceAll(/\s*\n\s*/g, " ")}\``;
}

function renderOption(name: string, option: Option) {
  const type = readableTypes.reduce(
    (text, [from, to]) => text.replace(from, to),
    option.type,
  );
  const facts = [`**Type:** ${escape(type)}`];
  if (option.readOnly) facts.push("**Read-only**");
  else if (option.default)
    facts.push(`**Default:** ${renderText(option.default)}`);
  else facts.push("**Required**");
  if (option.example) facts.push(`**Example:** ${renderText(option.example)}`);

  const id = name.replace("nixSeal.", "").replaceAll(/\.<name>|</g, "");
  return [
    `### \`${name.replace("nixSeal.", "")}\` [#${id.replaceAll(".", "-")}]`,
    escape(option.description.trim()),
    facts.map((fact) => `- ${fact}`).join("\n"),
  ].join("\n\n");
}

const groups = [
  { title: "Module", prefix: "nixSeal." },
  { title: "Secrets", prefix: "nixSeal.secrets." },
  { title: "Templates", prefix: "nixSeal.templates." },
];
const sections = groups.map(({ title, prefix }) => {
  const names = Object.keys(options).filter(
    (name) =>
      // The longest matching prefix wins, so no option appears twice.
      groups.findLast((group) => name.startsWith(group.prefix))?.prefix ===
      prefix,
  );
  const intro =
    prefix === "nixSeal."
      ? "Set under `nixSeal`."
      : `Set under \`${prefix}<name>\`.`;
  return [
    `## ${title}`,
    intro,
    ...names.map((name) => renderOption(name, options[name]!)),
  ].join("\n\n");
});

writePage("reference/options.md", {
  title: "Options",
  description: "Every module option, with its type and default.",
  editPath: "nix/modules/options.nix",
  body: `Generated from the module source. NixOS, nix-darwin and Home Manager have the same
options, with these exceptions: \`neededForUsers\` and \`deferred\` exist only on NixOS, and
\`owner\` and \`group\` not in Home Manager.\n\n${sections.join("\n\n")}\n`,
});
