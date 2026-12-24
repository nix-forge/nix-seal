"use client";

import { useEffect, useRef, useState } from "react";
import { Seal } from "./seal";

const answers = {
  nobody: ["Who’s asking?", "I’m holding your backup password."],
  server: ["Oh, it’s you! Here you go.", "Your server has the key."],
  stranger: ["Nope, not for you.", "Copying the repo doesn’t get you the key."],
} as const;

/** The promise in one picture: the seal opens his letter for your server only. */
export function SealDemo() {
  const [asker, setAsker] = useState<keyof typeof answers>("nobody");
  const svg = useRef<SVGSVGElement>(null);

  // He keeps an eye on the pointer.
  useEffect(() => {
    const pupils = svg.current!.querySelectorAll<SVGGElement>(".seal-pupil");
    const look = (event: PointerEvent) => {
      const box = svg.current!.getBoundingClientRect();
      const x = event.clientX - box.x - box.width / 2;
      const y = event.clientY - box.y - box.height * 0.29;
      const distance = Math.hypot(x, y) || 1;
      const reach = Math.min(8, distance / 14) / distance;
      for (const pupil of pupils)
        pupil.style.transform = `translate(${x * reach}px, ${y * reach * 0.6}px)`;
    };
    addEventListener("pointermove", look);
    return () => removeEventListener("pointermove", look);
  }, []);

  const [says, because] = answers[asker];
  return (
    <figure
      className="seal-demo not-prose"
      data-asker={asker}
      data-seal={asker === "server" ? "open" : "shut"}
    >
      <figcaption className="seal-says" aria-live="polite">
        <strong>{says}</strong> {because}
      </figcaption>
      <svg ref={svg} viewBox="196 106 408 530" aria-hidden="true">
        <Seal />
      </svg>
      <div
        className="flex gap-3"
        role="group"
        aria-label="Who asks for the password?"
      >
        <button
          className="button"
          type="button"
          aria-pressed={asker === "server"}
          onClick={() => setAsker("server")}
        >
          Your server
        </button>
        <button
          className="button"
          type="button"
          aria-pressed={asker === "stranger"}
          onClick={() => setAsker("stranger")}
        >
          A stranger
        </button>
      </div>
    </figure>
  );
}
