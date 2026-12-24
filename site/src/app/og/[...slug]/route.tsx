import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ImageResponse } from "next/og";
import { notFound } from "next/navigation";
import { appName, headline, tagline } from "@/lib/shared";
import { source } from "@/lib/source";

export const revalidate = false;
export const dynamicParams = false;

// Not in public/, because only these images use it.
const seal = `data:image/svg+xml;base64,${readFileSync(join(process.cwd(), "../.github/assets/seal.svg"), "base64")}`;

const font = readFileSync(
  join(
    process.cwd(),
    "node_modules/@fontsource/gabarito/files/gabarito-latin-600-normal.woff",
  ),
);

/** Social preview images. /og/image.png is the one of the landing page. */
export async function GET(
  _request: Request,
  { params }: RouteContext<"/og/[...slug]">,
) {
  const slugs = (await params).slug.slice(0, -1);
  const page = slugs.length > 0 ? source.getPage(slugs) : undefined;
  if (slugs.length > 0 && !page) notFound();

  return new ImageResponse(
    <div
      style={{
        width: "100%",
        height: "100%",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        padding: "60px 64px",
        background: "#0b3a5b",
        color: "#f2f9fc",
        fontFamily: "Gabarito",
      }}
    >
      <img
        src={seal}
        alt=""
        width={408}
        height={530}
        style={{ position: "absolute", right: 72, bottom: 50 }}
      />
      <span style={{ fontSize: 40, color: "#b9dcec" }}>{appName}</span>
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: 24,
          width: 600,
        }}
      >
        <span style={{ fontSize: 62, lineHeight: 1.05 }}>
          {page?.data.title ?? headline}
        </span>
        <span style={{ fontSize: 27, lineHeight: 1.4, color: "#b9dcec" }}>
          {page?.data.description ?? tagline}
        </span>
      </div>
    </div>,
    {
      width: 1200,
      height: 630,
      fonts: [{ name: "Gabarito", data: font, weight: 600 }],
    },
  );
}

export function generateStaticParams() {
  return [[], ...source.getPages().map((page) => page.slugs)].map((slugs) => ({
    slug: [...slugs, "image.png"],
  }));
}
