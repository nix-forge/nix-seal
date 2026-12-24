export const appName = "nix-seal";
export const tagline =
  "nix-seal locks your passwords, tokens and keys, and only your own computers can open them. For NixOS, macOS and Home Manager.";
export const headline = "Go ahead, keep your passwords in Git.";
export const basePath = "/nix-seal";
export const siteUrl = `https://nix-forge.github.io${basePath}`;
export const repoUrl = "https://github.com/nix-forge/nix-seal";

export function pageImagePath(slugs: string[]) {
  return ["/og", ...slugs, "image.png"].join("/");
}
