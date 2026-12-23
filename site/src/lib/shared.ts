export const appName = "nix-seal";
export const tagline =
  "Encrypted passwords, tokens and keys for NixOS, macOS and Home Manager. nix-seal asks for each one once, and your next rebuild delivers it.";
export const headline =
  "Put your passwords in Git. Only your machines can open them.";
export const basePath = "/nix-seal";
export const siteUrl = `https://nix-forge.github.io${basePath}`;
export const repoUrl = "https://github.com/nix-forge/nix-seal";

export function pageImagePath(slugs: string[]) {
  return ["/og", ...slugs, "image.png"].join("/");
}
