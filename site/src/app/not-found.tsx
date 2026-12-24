import Link from "next/link";
import { Seal } from "@/components/seal";

export default function NotFound() {
  return (
    <main className="mx-auto flex max-w-xl flex-1 flex-col justify-center gap-4 px-6 py-16">
      <svg
        className="w-56 rounded-2xl bg-sea"
        viewBox="150 76 500 580"
        data-seal="shut"
        aria-hidden="true"
      >
        <Seal />
      </svg>
      <h1 className="display mt-4 text-4xl font-bold">
        There is nothing to open here
      </h1>
      <p className="text-fd-muted-foreground">
        This page may have moved. Start from the{" "}
        <Link className="link" href="/docs">
          introduction
        </Link>{" "}
        or the{" "}
        <Link className="link" href="/docs/quick-start">
          quick start
        </Link>
        .
      </p>
    </main>
  );
}
