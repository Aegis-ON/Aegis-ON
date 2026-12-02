import React from "react";

export const assetKindLabel = (kind) =>
  ({
    windows_pc: "Windows PC",
    ot_decoy: "OT 허니팟",
    network_sensor: "Suricata NIDS",
    host: "관찰 호스트",
  })[kind] || "관찰 장비";

const colors = {
  windows_pc: { accent: "#70c5df", dark: "#1d2d34", front: "#35474f", top: "#61747d" },
  ot_decoy: { accent: "#e5b866", dark: "#30291d", front: "#514633", top: "#74664c" },
  network_sensor: { accent: "#6ad1b0", dark: "#17312b", front: "#2c4a42", top: "#4d7165" },
  host: { accent: "#a9bbc2", dark: "#252e32", front: "#414e53", top: "#66757a" },
};

export default function AssetIcon({
  kind = "host",
  width = 104,
  height = 82,
  x,
  y,
  className = "",
}) {
  const palette = colors[kind] || colors.host;
  const svgProps = {
    viewBox: "0 0 120 100",
    width,
    height,
    className,
    "aria-hidden": "true",
    focusable: "false",
    ...(x == null ? {} : { x, y }),
  };

  if (kind === "windows_pc") {
    return (
      <svg {...svgProps}>
        <ellipse cx="59" cy="88" rx="46" ry="6" fill="#000" opacity=".34" />
        <polygon points="43,15 60,5 101,17 83,28" fill={palette.top} stroke="#81959d" />
        <polygon points="43,15 83,28 83,55 43,42" fill={palette.dark} stroke="#81959d" />
        <polygon points="83,28 101,17 101,44 83,55" fill="#1a252a" stroke="#81959d" />
        <polygon points="48,17 81,27 81,47 48,37" fill={palette.accent} opacity=".88" />
        <path d="M53 21l23 7M52 27l29 9M50 33l19 6" stroke="#e5f5f8" opacity=".52" />
        <polygon points="61,54 72,50 75,63 64,67" fill="#64767c" stroke="#91a5ac" />
        <polygon points="55,67 72,61 85,66 68,73" fill="#53636a" stroke="#91a5ac" />
        <polygon points="14,48 34,37 56,49 36,61" fill={palette.top} stroke="#82949a" />
        <polygon points="14,48 36,61 36,88 14,75" fill={palette.dark} stroke="#82949a" />
        <polygon points="36,61 56,49 56,76 36,88" fill={palette.front} stroke="#82949a" />
        <circle cx="45" cy="59" r="2" fill={palette.accent} />
        <path d="M42 66v11m5-14v12m5-15v12" stroke="#9aabb0" strokeWidth="1.5" />
      </svg>
    );
  }

  if (kind === "ot_decoy") {
    return (
      <svg {...svgProps}>
        <ellipse cx="60" cy="89" rx="43" ry="6" fill="#000" opacity=".34" />
        <polygon points="24,25 47,12 98,27 73,41" fill={palette.top} stroke="#9c8b68" />
        <polygon points="24,25 73,41 73,82 24,65" fill={palette.front} stroke="#9c8b68" />
        <polygon points="73,41 98,27 98,68 73,82" fill={palette.dark} stroke="#9c8b68" />
        <polygon points="31,30 47,21 89,33 73,42" fill="#202b2c" stroke="#918263" />
        <circle cx="41" cy="33" r="2.4" fill={palette.accent} />
        <circle cx="49" cy="36" r="2.4" fill="#da6860" />
        <circle cx="57" cy="38" r="2.4" fill="#83bf83" />
        <path d="M34 47l28 9m-28-2 28 9m-28-2 28 9" stroke="#b9a77e" strokeWidth="1.6" opacity=".8" />
        <path d="M80 48v5m8-9v5m-8 6v5m8-9v5m-8 6v5m8-9v5" stroke={palette.accent} strokeWidth="2.5" strokeLinecap="round" />
        <path d="M31 68v6m7-4v6m7-4v6m7-4v6" stroke="#d2c7ad" strokeWidth="1.5" />
      </svg>
    );
  }

  if (kind === "network_sensor") {
    return (
      <svg {...svgProps}>
        <ellipse cx="59" cy="85" rx="48" ry="6" fill="#000" opacity=".34" />
        <polygon points="14,39 39,24 106,39 80,55" fill={palette.top} stroke="#78948b" />
        <polygon points="14,39 80,55 80,72 14,55" fill={palette.front} stroke="#78948b" />
        <polygon points="80,55 106,39 106,56 80,72" fill={palette.dark} stroke="#78948b" />
        <path d="M26 44l44 11m-43-4 42 11" stroke="#aab9b5" strokeWidth="1" opacity=".7" />
        <circle cx="34" cy="52" r="2.4" fill={palette.accent} />
        <circle cx="42" cy="54" r="2.4" fill="#82c783" />
        <rect x="52" y="55" width="5" height="5" rx=".7" transform="skewY(14)" fill="#11191a" stroke={palette.accent} />
        <rect x="63" y="58" width="5" height="5" rx=".7" transform="skewY(14)" fill="#11191a" stroke={palette.accent} />
        <path d="M28 36V19m8 18V14" stroke="#91a7a0" strokeWidth="2" />
        <circle cx="28" cy="18" r="2" fill={palette.accent} />
        <circle cx="36" cy="13" r="2" fill={palette.accent} />
      </svg>
    );
  }

  return (
    <svg {...svgProps}>
      <ellipse cx="60" cy="88" rx="42" ry="6" fill="#000" opacity=".34" />
      <polygon points="24,29 49,15 97,29 72,44" fill={palette.top} stroke="#91a3aa" />
      <polygon points="24,29 72,44 72,82 24,66" fill={palette.front} stroke="#91a3aa" />
      <polygon points="72,44 97,29 97,67 72,82" fill={palette.dark} stroke="#91a3aa" />
      <path d="M34 42l28 9m-28-2 28 9m-28-2 28 9" stroke={palette.accent} strokeWidth="2" opacity=".8" />
      <circle cx="84" cy="51" r="2" fill={palette.accent} />
      <circle cx="84" cy="59" r="2" fill="#e7bb68" />
    </svg>
  );
}
