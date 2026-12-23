import "./seal.css";

// The same drawings as in .github/assets. Change them together.
const keyhole = "M400 487a11 11 0 0 1 6 20l4 15h-20l4-15a11 11 0 0 1 6-20z";

/** What only his friends get to see. */
const secret = ["backup password", "tide-otter-lamp-42"] as const;

function Eye({ x }: { x: number }) {
  return (
    <>
      <g className="seal-awake">
        <g className="seal-pupil">
          <circle className="seal-ink" cx={x} cy="224" r="33" />
          <circle fill="#fff" cx={x - 11} cy="230" r="8.5" />
        </g>
        <path className="seal-fur" d={`M${x - 46} 218h92v-46h-92z`} />
        <path className="seal-line" strokeWidth="10" d={`M${x - 36} 218h72`} />
      </g>
      <path
        className="seal-line seal-smile"
        strokeWidth="13"
        d={`M${x - 32} 234q32-42 64 0`}
      />
    </>
  );
}

function Flipper() {
  return (
    <path
      className="seal-shade"
      d="M130 482C140 450 178 446 200 470C220 492 242 508 240 534C238 558 206 562 178 550C146 536 124 512 130 482Z"
    />
  );
}

/**
 * A seal with a letter, 680 by 580, that he opens for some. The nearest
 * data-seal attribute says whether it is "shut" or "open".
 */
export function Seal() {
  return (
    <>
      <path
        className="seal-fur"
        d="M400 84C520 84 596 156 604 262C610 340 690 440 704 650H96C110 440 190 340 196 262C204 156 280 84 400 84Z"
      />
      <Eye x={292} />
      <Eye x={508} />
      <ellipse
        className="seal-shade"
        cx="400"
        cy="284"
        rx="104"
        ry="52"
        opacity=".55"
      />
      {[-1, 1].map((side) => (
        <g key={side} className="seal-ink" opacity=".45">
          <circle cx={400 + side * 72} cy="278" r="4.5" />
          <circle cx={400 + side * 92} cy="292" r="4.5" />
          <circle cx={400 + side * 70} cy="302" r="4.5" />
        </g>
      ))}
      <path
        className="seal-ink"
        d="M376 258h48c10 0 13 10 6 17l-20 19c-6 6-14 6-20 0l-20-19c-7-7-4-17 6-17z"
      />
      <path
        className="seal-line seal-awake"
        strokeWidth="8"
        d="M400 288v14M370 309q15-7 30-7t30 7"
      />
      <path
        className="seal-line seal-smile"
        strokeWidth="8"
        d="M352 296q24 26 48 0q24 26 48 0"
      />

      <g className="seal-letter">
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
          <rect fill="#fff" x="238" y="398" width="324" height="200" rx="10" />
          <text className="seal-label" x="400" y="438">
            {secret[0]}
          </text>
          <text className="seal-value" x="400" y="478">
            {secret[1]}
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
        <g className="seal-wax">
          <path
            fill="#e0402f"
            d="M400 456c22-4 31 7 41 18s23 20 17 37-10 26-25 34-24 12-42 7-34-7-41-24-10-27-2-43 24-25 52-29z"
          />
          <circle fill="#b52c1e" cx="400" cy="504" r="31" />
          <path fill="#e0402f" d={keyhole} />
        </g>
      </g>
      <Flipper />
      <g transform="matrix(-1 0 0 1 800 0)">
        <Flipper />
      </g>
    </>
  );
}
