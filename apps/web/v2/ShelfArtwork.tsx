import { useState } from "react";
import type { Listing } from "../../../platform/sdk/src/client";
import day from "./art/day.svg";
import night from "./art/night.svg";

export type Dream = Listing;
export function raster(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length < 2_000_000 &&
    /^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(value)
  );
}
const shapes = [
  "book",
  "radio",
  "compass",
  "camera",
  "notes",
  "orbit",
  "mail",
  "clock",
  "mountain",
  "moon",
] as const;
export function motif(label: string) {
  if (/图书|阅读|书房|书库|读书|手册|文库/.test(label)) return "book";
  if (/音乐|唱片|电台|音频|随身听|声音|收音/.test(label)) return "radio";
  if (/相机|相册|照片|相馆|摄影|影像/.test(label)) return "camera";
  if (/手账|笔记|笔录|便笺|写作|手记|日记|记录/.test(label)) return "notes";
  if (/天文|宇宙|星/.test(label)) return "orbit";
  if (/邮件|邮局|信笺|书信|通信|消息|来信/.test(label)) return "mail";
  if (/时间|专注|时钟|计时|番茄|日历/.test(label)) return "clock";
  if (/旅行|地图|漫游|城市|足迹/.test(label)) return "compass";
  if (/自然|园艺|山野|植物|天气/.test(label)) return "mountain";
  if (/睡眠|夜|晚安|月亮/.test(label)) return "moon";
  let seed = 0;
  for (const c of label) seed = (seed * 31 + c.charCodeAt(0)) % 9973;
  return shapes[seed % shapes.length];
}

// The illustration is a category fallback. The publisher's icon always wins.
function Pictogram({ shape }: { shape: ReturnType<typeof motif> }) {
  switch (shape) {
    case "book":
      return (
        <>
          <path d="M10 18h36v23q-9-2-18 2-9-4-18-2z" className="gold" />
          <path d="M12 14q9-1 16 3v23q-8-4-16-3zm32 0q-9-1-16 3v23q8-4 16-3z" />
          <path d="M35 13v13l3-3 3 3V12" className="gold" />
          <path
            d="m16 21 8 1m-8 4 8 1m-8 4 8 1m4-14v21m4-8 8-1"
            stroke="var(--colorPaletteBrownBorderActive)"
            strokeWidth="1.4"
            opacity=".7"
            fill="none"
          />
        </>
      );
    case "radio":
      return (
        <>
          <path d="m15 20 24-11" stroke="currentColor" strokeWidth="2" />
          <rect x="10" y="18" width="36" height="24" rx="5" />
          <circle cx="22" cy="30" r="8" className="ink" />
          <circle cx="22" cy="30" r="5" fill="none" stroke="currentColor" strokeWidth="1.5" />
          <circle cx="22" cy="30" r="2.6" className="gold" />
          <rect x="32" y="24" width="10" height="5" rx="1" className="gold" />
          <path d="M35 23v7" stroke="var(--colorNeutralBackgroundStatic)" strokeWidth="1.5" />
          <circle cx="34" cy="35" r="2" className="ink" />
          <circle cx="40" cy="35" r="2" className="ink" />
        </>
      );
    case "camera":
      return (
        <>
          <rect x="10" y="18" width="36" height="24" rx="5" />
          <path d="M10 24h36v12H10z" className="ink" />
          <path d="M18 19l4-6h12l4 6" />
          <circle cx="28" cy="30" r="11" />
          <circle cx="28" cy="30" r="8.7" className="ink" />
          <circle cx="28" cy="30" r="6" fill="var(--colorPaletteBlueBorderActive)" />
          <circle cx="26" cy="28" r="2" />
          <circle cx="41" cy="21" r="2" className="gold" />
        </>
      );
    case "notes":
      return (
        <>
          <g transform="rotate(10 26 27)">
            <rect x="14" y="11" width="26" height="34" rx="3" />
            <path d="M19 11v34" stroke="var(--colorPaletteMarigoldBackground3)" strokeWidth="2" />
            <path
              fill="none"
              stroke="var(--colorPaletteLavenderBorderActive)"
              strokeWidth="1.5"
              d="M23 19h12M23 24h10m-10 5h6"
            />
            <path d="M29 38l1-7 12-18 5 4-13 18z" className="gold" />
            <path d="m29 38 1-7 4 4z" className="ink" />
          </g>
        </>
      );
    case "orbit":
      return (
        <>
          <circle cx="28" cy="28" r="14" className="gold" />
          <path
            d="M14 27q17-2 24-9m-20 19q11-1 23-9"
            fill="none"
            stroke="currentColor"
            strokeWidth="3"
            opacity=".55"
          />
          <ellipse
            cx="28"
            cy="28"
            rx="24"
            ry="6"
            transform="rotate(-24 28 28)"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
          />
          <path d="M14 9l1.5 4L20 14l-4.5 1.5L14 20l-1.5-4.5L8 14l4.5-1zM42 38l1 3 3 1-3 1-1 3-1-3-3-1 3-1z" />
        </>
      );
    case "clock":
      return (
        <>
          <path
            d="M18 16q-4-7-9 1l5 4M38 16q4-7 9 1l-5 4M18 41l-3 4m23-4 3 4"
            stroke="currentColor"
            strokeWidth="3"
          />
          <circle cx="28" cy="28" r="16" className="gold" />
          <circle cx="28" cy="28" r="13.5" />
          <path
            d="M28 19v10l6 3"
            stroke="var(--colorNeutralBackgroundStatic)"
            strokeWidth="2.6"
            fill="none"
          />
        </>
      );
    case "mail":
      return (
        <>
          <rect x="10" y="16" width="36" height="26" rx="4" />
          <path
            d="m10 18 18 14 18-14M12 40l12-11m20 11-12-11"
            stroke="var(--colorPaletteMarigoldBackground3)"
            strokeWidth="2"
            fill="none"
          />
          <circle cx="28" cy="31" r="5" className="gold" />
        </>
      );
    case "compass":
      return (
        <>
          <circle cx="28" cy="28" r="16.5" fill="none" stroke="currentColor" strokeWidth="2" />
          <path d="m38 18-6 14-8-8z" className="gold" />
          <path d="m18 38 6-14 8 8z" />
          <circle cx="28" cy="28" r="2.3" className="ink" />
          <path d="M28 11v4m13 13h4M28 41v4M11 28h4" stroke="currentColor" strokeWidth="2" />
        </>
      );
    case "mountain":
      return (
        <>
          <circle cx="36" cy="17" r="6" className="gold" />
          <path d="m6 41 15-24 7 11 6-7 16 20z" fill="var(--colorPaletteTealBorderActive)" />
          <path d="m12 31 9-14 7 11 6-7 6 8-6-2-6 6-7-6z" />
          <path d="m8 41 14-7 8 4 10-6 10 9z" opacity=".44" />
        </>
      );
    case "moon":
      return (
        <>
          <path d="M35 12a17 17 0 1 0 10 23A17 17 0 0 1 35 12z" className="gold" />
          <path d="m39 13 2 6 6 2-6 2-2 6-2-6-6-2 6-2zm-17-4 1 3 4 1-4 1-1 4-1-4-4-1 4-1z" />
        </>
      );
  }
}

export function Icon({ item }: { item: Pick<Dream, "title" | "category" | "icon"> }) {
  const [broken, fail] = useState("");
  const shape = motif(`${item.title} ${item.category}`);
  return (
    <span className="shelfIcon" data-symbol={shape} aria-hidden="true">
      {raster(item.icon) && item.icon !== broken ? (
        <img
          alt=""
          decoding="async"
          loading="lazy"
          src={item.icon}
          onError={(e) => fail(e.currentTarget.src)}
        />
      ) : (
        <svg
          viewBox="0 0 56 56"
          role="presentation"
          fill="currentColor"
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <circle cx="14" cy="-22" r="48" opacity=".14" />
          <path d="M0 48q30-25 56-24v32H0z" opacity=".09" />
          <Pictogram shape={shape} />
        </svg>
      )}
    </span>
  );
}
function Coast() {
  return (
    <svg
      className="shelfCoast"
      role="presentation"
      viewBox="0 0 500 200"
      preserveAspectRatio="xMaxYMid slice"
      fill="currentColor"
    >
      <g className="shelf-fill-sun">
        <circle cx="390" cy="93" r="58" opacity=".24" />
        <circle cx="390" cy="93" r="47" opacity=".28" />
        <circle cx="390" cy="93" r="38" />
      </g>
      <g className="shelfDay">
        <path
          d="M200 54q5-5 28-6a24 24 0 0145-5q17-8 26 6l34 5zM388 50q8-6 19-6 10-17 23-5 9-10 19 2l34 9zM254 85q8-6 20-6a23 23 0 0141 0l56 6z"
          opacity=".62"
        />
        <path
          d="M326 54q6-1 10 4l6-8m-30 15q5 0 7 3l6-6m39-24q6-1 9 4l7-7"
          fill="none"
          className="shelf-stroke-land"
          strokeLinecap="round"
        />
      </g>
      <g className="shelfNight">
        <path d="m273 18 4 8 8 2-8 2-4 9-2-9-9-2 9-2zm68 39 2 5 6 1-6 2-2 6-2-6-6-2 6-1zm81-39 2 7 7 2-7 2-2 6-2-6-6-2 6-2z" />
        <path
          d="M281 80Q339 6 500 19M271 82Q339 1 500 12"
          fill="none"
          stroke="currentColor"
          opacity=".42"
        />
        <circle cx="346" cy="34" r="2" />
        <circle cx="390" cy="39" r="2" />
        <circle cx="318" cy="13" r="1.5" />
      </g>
      <path
        d="M0 130V74q110 46 210 17t183 39zM383 130q56-14 117-63v63z"
        className="shelf-fill-land"
        opacity=".24"
      />
      <path
        d="M0 105q50 26 150 7t198 18H0zM412 130q27-9 88-43v43z"
        className="shelf-fill-land"
        opacity=".42"
      />
      <path d="M0 130h500v70H0z" className="shelf-fill-water" opacity=".46" />
      <g className="shelf-stroke-sun" fill="none" strokeLinecap="round">
        <path
          d="M363 131h51m-58 5h62m-46 7h34m-54 5h47m-43 11h41m-47 9h24m-31 12h28"
          strokeWidth="3"
        />
        <path d="M279 140h46m15 4h19m-47 5h21m-30 10h35m-36 12h9m30-7h20m-36 18h13m23-11h17m15-16h11m-6-15h27" />
      </g>
      <path d="M356 200q60-68 88-66 35-2 56-31v97z" className="shelf-fill-land" />
      <path d="M401 173q49-39 99-41v68H392z" className="shelf-fill-water" opacity=".48" />
      <g transform="translate(449 83)">
        <path d="M-5 3H6l6 50h-23z" />
        <path d="M-7 16H7l1 8H-8zm-2 19H9l1 9h-20z" fill="var(--colorPalettePumpkinBorderActive)" />
        <path d="M-8 4v-15h16V4z" fill="var(--colorPaletteMarigoldBackground3)" />
        <path d="M0-7-100-25v35z" opacity=".34" />
        <path
          d="M-9 3H9v5H-9zM0-24l11 13h-22zM-1 14h3v4h-3zM-1 28h3v4h-3zM-3 53v-6q3-4 6 0v6z"
          className="shelf-fill-land"
        />
        <path d="M-7-10V3m14-13V3M0-24v-4" className="shelf-stroke-land" strokeWidth="2" />
      </g>
      <path d="m322 138 12-19v19zm14 0v-20l9 20z" />
      <path
        d="M319 140h30l-7 4h-18zM462 139l8-23h-4l7-20 7 20h-4l9 23zM480 126l9-26h-4l9-24 6 20v30z"
        className="shelf-fill-land"
      />
    </svg>
  );
}
export function Landscape({ coast = false }: { coast?: boolean }) {
  return (
    <span className="shelfLandscape" aria-hidden="true">
      {coast ? (
        <Coast />
      ) : (
        <>
          <img className="shelfDay" alt="" src={day} />
          <img className="shelfNight" alt="" src={night} />
        </>
      )}
    </span>
  );
}
