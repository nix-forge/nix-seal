import { ServerCodeBlock } from "fumadocs-ui/components/codeblock.rsc";
import Link from "next/link";
import type { ReactNode } from "react";
import { Seal } from "@/components/seal";
import { SealDemo } from "@/components/seal-demo";
import { repoUrl } from "@/lib/shared";

const config = `nixSeal.secrets = {
  cloudflare-token.description =
    "Cloudflare: My Profile, API Tokens";
  paperless-admin.generate = true;
  backup-password.generate = true;
};

# Then use each one where an option wants a file:
services.paperless.passwordFile =
  config.nixSeal.secrets.paperless-admin.path;`;

const recipes = [
  [
    "Home server",
    "Paperless with HTTPS and a nightly backup",
    "/docs/recipes/home-server",
  ],
  [
    "Laptop",
    "Your Wi-Fi and your login, from the first boot",
    "/docs/recipes/laptop",
  ],
  [
    "Vaultwarden",
    "A password manager that can send email",
    "/docs/recipes/self-hosted-apps#vaultwarden",
  ],
  [
    "Grafana",
    "A real password instead of admin/admin",
    "/docs/recipes/self-hosted-apps#grafana",
  ],
  [
    "Tailscale and backups",
    "A machine that joins your network by itself",
    "/docs/quick-start",
  ],
  [
    "Your own program",
    "A Discord bot that reads its token safely",
    "/docs/recipes/development#a-program-of-your-own",
  ],
  [
    "Private flakes",
    "A GitHub token that is not in nix.conf",
    "/docs/recipes/development#private-flake-inputs",
  ],
  [
    "Home Manager",
    "Mail in the terminal and an SSH key",
    "/docs/recipes/home-manager",
  ],
] as const;

const situations = [
  [
    "Someone copies your repository",
    "They see what your secrets are called, and none of the values. The encryption is built to withstand quantum computers too.",
  ],
  [
    "Someone replaces a password with their own",
    "Your machines see that you did not sign it. The rebuild stops, and they keep the old one.",
  ],
  [
    "Someone forks your configuration",
    "They get a key of their own, and nix-seal asks them for their own passwords.",
  ],
  [
    "Your laptop is stolen",
    "Remove it with one command. nix-seal then lists every password it could read, so that you can change them.",
  ],
  [
    "You lose your own key",
    "The recovery code that you wrote down on the first day brings everything back.",
  ],
] as const;

const comparison = [
  ["Asks for what is missing", "Yes", "No", "No"],
  ["Creates passwords for you", "Yes", "No", "No"],
  [
    "Notices a secret changed by someone else",
    "Yes, by signature",
    "No",
    "Edits, not a replaced file",
  ],
  ["Withstands quantum computers", "Always", "Not with SSH keys", "Optional"],
  ["Secrets inside a configuration file", "Yes", "No", "Yes"],
  ["Cloud KMS or GPG", "No", "No", "Yes"],
  ["Years of use", "No, it is new", "Yes", "Yes"],
] as const;

const band = "mx-auto w-full max-w-6xl px-5 sm:px-8";

function Heading({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="max-w-2xl">
      <h2 className="display text-3xl font-bold sm:text-4xl">{title}</h2>
      <p className="mt-4 text-lg text-fd-muted-foreground">{children}</p>
    </div>
  );
}

function Terminal({ children }: { children: ReactNode }) {
  return (
    <div className="terminal" tabIndex={0} role="region" aria-label="Terminal">
      {children}
    </div>
  );
}

export default function HomePage() {
  return (
    <main>
      <section className="bg-sea text-white">
        <div
          className={`${band} grid items-end gap-x-12 gap-y-10 py-12 lg:grid-cols-[1.05fr_1fr]`}
        >
          <div className="self-center">
            <h1 className="display text-[2.7rem] leading-[1.04] font-bold text-balance sm:text-6xl">
              Go ahead, keep your passwords in Git.
            </h1>
            <p className="mt-6 max-w-lg text-lg text-foam">
              nix{"\u2011"}seal locks each one, and only your own computers can
              open them. It works with NixOS, macOS and Home Manager, and your
              next rebuild puts every password where it belongs.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Link className="button button-wax" href="/docs/quick-start">
                Get started
              </Link>
              <a className="button" href={repoUrl}>
                View on GitHub
              </a>
            </div>
          </div>
          <SealDemo />
        </div>
      </section>

      <section className={`${band} py-20`}>
        <Heading title="nix-seal creates your passwords">
          This server runs Paperless, a home for scanned documents, with HTTPS
          and a nightly backup. You say what it needs. nix-seal creates the two
          passwords and asks you for the token.
        </Heading>
        <div className="mt-10 grid items-start gap-5 lg:grid-cols-2">
          <ServerCodeBlock
            lang="nix"
            code={config}
            codeblock={{ title: "home-server.nix", className: "my-0" }}
          />
          <Terminal>
            <b>$ nix-seal fill server</b>
            {"\nReading the configuration of server ...\n"}
            <i className="done">Generated:</i>
            {
              " backup-password, paperless-admin\n\ncloudflare-token for server (1 to go)\n  Cloudflare: My Profile, API Tokens\nValue (hidden; Enter skips it):\n"
            }
            <i className="done">Saved.</i>
            {"\n\n"}
            <i>Next:</i>
            {
              " commit the change in Git and rebuild: server\nNothing is missing for server."
            }
          </Terminal>
        </div>
        <div className="mt-14 grid items-center gap-x-5 gap-y-6 lg:grid-cols-2">
          <div className="lg:pr-8">
            <h3 className="display text-2xl font-bold">
              Forget one, and it tells you
            </h3>
            <p className="mt-3 text-lg text-fd-muted-foreground">
              No service that fails at night because a password is missing. The
              rebuild stops before it changes anything, and names the command to
              run.
            </p>
          </div>
          <Terminal>
            <b>$ sudo nixos-rebuild switch --flake .#server</b>
            {"\n"}
            <em>error:</em>
            {
              " nix-seal: 'server' has no access to these\n  secrets yet: cloudflare-token.\n  Run: "
            }
            <b>nix-seal fill server</b>
          </Terminal>
        </div>
      </section>

      <section className="border-t bg-fd-card">
        <div className={`${band} py-20`}>
          <Heading title="Start from something you run">
            Complete configurations to copy, each with where to get the values
            and how to see that it works.
          </Heading>
          <ul className="mt-10 grid gap-px overflow-hidden rounded-xl border bg-fd-border sm:grid-cols-2 lg:grid-cols-4">
            {recipes.map(([name, what, href]) => (
              <li key={name} className="bg-fd-background">
                <Link
                  className="block h-full p-6 transition-colors hover:bg-fd-muted"
                  href={href}
                >
                  <h3 className="display text-xl font-semibold">{name}</h3>
                  <p className="mt-2 text-fd-muted-foreground">{what}</p>
                </Link>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="overflow-hidden border-y">
        <div className={`${band} relative py-20`}>
          <Heading title="What if your repository leaks?">
            Git copies everything and forgets nothing, so nix-seal expects it to
            happen. The{" "}
            <Link className="link" href="/docs/concepts/security">
              security page
            </Link>{" "}
            also says what is not protected.
          </Heading>
          <dl className="mt-10 divide-y border-y">
            {situations.map(([situation, result]) => (
              <div
                key={situation}
                className="grid gap-1 py-5 md:grid-cols-[2fr_3fr] md:gap-8"
              >
                <dt className="text-lg font-bold">{situation}</dt>
                <dd className="text-lg text-fd-muted-foreground">{result}</dd>
              </div>
            ))}
          </dl>
        </div>
      </section>

      <section className={`${band} py-20`}>
        <Heading title="Next to agenix and sops-nix">
          Both are good, and proven for years. The{" "}
          <Link className="link" href="/docs/concepts/comparison">
            full comparison
          </Link>{" "}
          says when they are the better choice. If you want to switch, you can{" "}
          <Link className="link" href="/docs/guides/migrate">
            move one secret at a time
          </Link>
          .
        </Heading>
        <div className="mt-10 overflow-x-auto rounded-xl border">
          <table className="w-full min-w-[44rem] text-left">
            <thead className="display bg-fd-card text-lg">
              <tr>
                <td className="p-4" />
                <th className="bg-sea p-4 font-semibold text-white">
                  nix-seal
                </th>
                <th className="p-4 font-semibold">agenix</th>
                <th className="p-4 font-semibold">sops-nix</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {comparison.map(([feature, ours, agenix, sops]) => (
                <tr key={feature}>
                  <th className="p-4 font-medium">{feature}</th>
                  <td className="bg-fd-muted p-4 font-semibold">{ours}</td>
                  <td className="p-4 text-fd-muted-foreground">{agenix}</td>
                  <td className="p-4 text-fd-muted-foreground">{sops}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className={`${band} grid gap-10 pb-24 lg:grid-cols-2`}>
        <div>
          <h2 className="display text-2xl font-bold sm:text-3xl">
            New, and small enough to read
          </h2>
          <p className="mt-4 text-lg text-fd-muted-foreground">
            Nobody has audited nix-seal independently yet, so keep a second copy
            of what you cannot replace. It is about 9,000 lines of Rust without{" "}
            <code>unsafe</code>, a daemon or a server, and{" "}
            <Link className="link" href="/docs/concepts/design">
              every design decision
            </Link>{" "}
            is written down.
          </p>
        </div>
        <div>
          <h2 className="display text-2xl font-bold sm:text-3xl">
            You are never locked in
          </h2>
          <p className="mt-4 text-lg text-fd-muted-foreground">
            The files are in a standard format. If nix-seal disappears one day,{" "}
            <Link
              className="link"
              href="/docs/guides/recovery#without-nix-seal"
            >
              OpenSSL opens them
            </Link>{" "}
            with your recovery code.
          </p>
        </div>
      </section>

      <footer className="overflow-hidden bg-sea text-white">
        <div className={`${band} pt-16 pb-10`}>
          <div className="flex items-end justify-between gap-8">
            <div className="pb-10">
              <h2 className="display text-3xl font-bold sm:text-4xl">
                Seal your first password
              </h2>
              <div className="mt-7 flex flex-wrap items-center gap-4">
                <Link className="button button-wax" href="/docs/quick-start">
                  Get started
                </Link>
                <Link className="button" href="/docs/recipes/home-server">
                  See a full example
                </Link>
              </div>
            </div>
            <svg
              className="hidden w-56 shrink-0 sm:block"
              viewBox="208 110 384 270"
              data-seal="shut"
              aria-hidden="true"
            >
              <Seal />
            </svg>
          </div>
          <div className="flex flex-wrap justify-between gap-4 border-t border-white/20 pt-6 text-sm text-foam">
            <p>MIT or Apache-2.0 licensed.</p>
            <nav className="flex flex-wrap gap-6" aria-label="Project">
              <Link href="/docs/project/contributing">Contributing</Link>
              <Link href="/docs/concepts/security">Security</Link>
              <a href={repoUrl}>GitHub</a>
            </nav>
          </div>
        </div>
      </footer>
    </main>
  );
}
