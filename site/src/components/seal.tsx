import type { ReactNode } from "react";
import "./seal.css";

// The same drawings as in .github/assets. Change them together.
const wax =
  "M53 -19C57 -8 59 9 54 20C50 31 38 42 28 48C17 54 2 59 -10 57C-22 54 -34 45 -42 35C-50 26 -58 12 -58 0C-59 -12 -52 -27 -44 -37C-36 -46 -22 -52 -10 -55C2 -57 19 -57 29 -51C40 -45 49 -31 53 -19Z";
const keyhole = "M0 -22a14.5 14.5 0 0 1 8 26.6l5.5 21h-27l5.5-21a14.5 14.5 0 0 1 8-26.6z";

/** Draws its children, and again on the other side of his nose. */
function Both({ children }: { children: ReactNode }) {
  return (
    <>
      {children}
      <g transform="matrix(-1 0 0 1 800 0)">{children}</g>
    </>
  );
}

function Face() {
  return (
    <g className="seal-face">
      <Both>
        <circle className="seal-muzzle" cx="370" cy="308" r="37" />
        <g className="seal-ink" opacity=".35">
          <circle cx="360" cy="306" r="3.5" />
          <circle cx="347" cy="316" r="3.5" />
          <circle cx="362" cy="323" r="3.5" />
        </g>
        <path
          className="seal-line seal-smile"
          strokeWidth="12.5"
          d="M288 268q32-41 64 0"
        />
      </Both>
      {/* Not mirrored: the light comes from one side. */}
      {[320, 480].map((x) => (
        <g key={x} className="seal-awake seal-pupil">
          <circle className="seal-ink" cx={x} cy="258" r="35" />
          <circle fill="#fff" cx={x - 10.5} cy="246" r="10.5" />
        </g>
      ))}
      <g className="seal-shade seal-brows">
        <Both>
          <ellipse
            cx="335"
            cy="200"
            rx="12.5"
            ry="7.5"
            transform="rotate(-16 335 200)"
          />
        </Both>
      </g>
      <path
        className="seal-ink"
        d="M382 274h36c11 0 15 10 7 18l-15 12c-6 5-14 5-20 0l-15-12c-8-8-4-18 7-18z"
      />
      <path
        className="seal-line seal-awake"
        strokeWidth="6.5"
        d="M380 308q10 12 20 0q10 12 20 0"
      />
      <path
        className="seal-line seal-smile"
        strokeWidth="8"
        d="M366 308q17 24 34 0q17 24 34 0"
      />
    </g>
  );
}

/** The encryption of the outer layer, over the dots of a lattice. */
function Stamp() {
  return (
    <g transform="translate(516 594) rotate(6)">
      <path
        className="seal-perforation"
        strokeWidth="9"
        strokeDasharray="0 11.25"
        d="M-45 -45h90v90h-90z"
      />
      <rect fill="#12608f" x="-39" y="-39" width="78" height="78" rx="3" />
      <path
        className="seal-lattice"
        strokeWidth="4.5"
        strokeDasharray="0 15"
        d="M-30 -29h61M-30 -20h61"
      />
      <text className="seal-method" y="7" fontSize="17.5">
        ML-KEM
      </text>
      <text className="seal-method" y="31" fontSize="25">
        1024
      </text>
    </g>
  );
}

function Letter() {
  return (
    <g transform="translate(160 185) scale(.6)">
      <rect
        className="seal-envelope-dark"
        x="214"
        y="388"
        width="372"
        height="262"
        rx="14"
      />
      <path
        className="seal-flap-back"
        d="M217 397L390 262q10-7 20 0L583 397z"
      />
      <g className="seal-paper">
        <rect x="238" y="398" width="324" height="244" rx="10" />
        <text className="seal-label" x="400" y="441">
          backup password
        </text>
        <text className="seal-value" x="400" y="486">
          otter-lamp-42
        </text>
      </g>
      <path
        className="seal-envelope"
        d="M214 402q0-14 12-6L386 505q14 10 28 0L574 396q12-8 12 6V636q0 14-14 14H228q-14 0-14-14z"
      />
      <path className="seal-fold" d="M218 644L352 482M582 644L448 482" />
      <path
        className="seal-flap"
        d="M216 396q4-8 14-8h340q10 0 14 8L414 526q-14 11-28 0z"
      />
      <Stamp />
      <g className="seal-wax">
        <g transform="translate(400 504) scale(.93)">
          <path fill="#dc3c2c" d={wax} />
          <circle fill="#a8291b" r="46" />
          <circle fill="#c23324" cy="2.5" r="43.5" />
          <path fill="#74170e" d={keyhole} />
          <path
            className="seal-shine"
            strokeWidth="3.5"
            d="M-48 -17A51 51 0 0 1 -28 -42M-21 -46.5l2.5 -1"
          />
        </g>
      </g>
    </g>
  );
}

/**
 * A seal who hugs a letter and opens it for some. He stands in 196 106 408 530.
 * The nearest data-seal attribute says whether the letter is "shut" or "open".
 */
export function Seal() {
  return (
    <>
      <Both>
        <path
          className="seal-tail"
          d="M356 560C316 544 262 550 226 572C204 586 208 606 232 606C222 620 238 632 260 628C304 622 350 608 380 592Z"
        />
      </Both>
      <path
        className="seal-fur"
        d="M400 126C491 126 552 178 552 251C552 308 546 344 551 366C560 400 578 450 578 502C578 569 521 600 400 600C279 600 222 569 222 502C222 450 240 400 249 366C254 344 248 308 248 251C248 178 309 126 400 126Z"
      />
      <path
        className="seal-side"
        d="M552 251C552 308 546 344 551 366C560 400 578 450 578 502C578 569 521 600 400 600C489 590 546 561 546 498C546 450 540 402 528 366C522 340 546 303 552 251Z"
      />
      <Face />
      <Letter />
      <Both>
        <path
          className="seal-shade"
          d="M254 392C230 401 214 437 220 469C226 499 256 516 290 514C314 512 318 492 301 480C282 467 278 448 280 426C282 401 275 384 254 392Z"
        />
      </Both>
    </>
  );
}
