"use client";

import { useEffect, useRef, useState } from "react";
import { Seal } from "./seal";

const readers = {
  shut: {
    name: "Anyone else",
    caption: "Has the whole repository, and still nothing to read.",
  },
  open: {
    name: "Your server",
    caption: "Opens it with its own key, in memory, when it starts.",
  },
} as const;

/** The promise in one picture: who gets to read the letter? */
export function SealDemo() {
  const [state, setState] = useState<keyof typeof readers>("shut");
  const svg = useRef<SVGSVGElement>(null);

  // He keeps an eye on the pointer.
  useEffect(() => {
    const pupils = svg.current!.querySelectorAll<SVGGElement>(".seal-pupil");
    const look = (event: PointerEvent) => {
      const box = svg.current!.getBoundingClientRect();
      const x = event.clientX - box.x - box.width / 2;
      const y = event.clientY - box.y - box.height * 0.28;
      const distance = Math.hypot(x, y) || 1;
      const reach = Math.min(9, distance / 14) / distance;
      for (const pupil of pupils)
        pupil.style.transform = `translate(${x * reach}px, ${y * reach * 0.6}px)`;
    };
    addEventListener("pointermove", look);
    return () => removeEventListener("pointermove", look);
  }, []);

  return (
    <figure className="seal-demo not-prose" data-seal={state}>
      <div
        className="seal-switch"
        role="group"
        aria-label="Who opens the letter?"
      >
        {(["open", "shut"] as const).map((name) => (
          <button
            key={name}
            type="button"
            aria-pressed={state === name}
            onClick={() => setState(name)}
          >
            {readers[name].name}
          </button>
        ))}
      </div>
      <figcaption aria-live="polite">{readers[state].caption}</figcaption>
      <svg ref={svg} viewBox="60 72 680 568" aria-hidden="true">
        <Seal />
      </svg>
    </figure>
  );
}
