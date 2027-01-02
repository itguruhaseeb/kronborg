// How the contrast of a page is measured. One function, `measure`, that runs inside the page: hand it to
// Playwright's `page.evaluate(measure)`. scripts/dark_check.mjs walks the console with it; a walk that
// reaches pages the console shows only to a person who signed in can use it as well. A walk written in
// another language can read this file, take the text from "function measure" to the end, and evaluate
// that: the function needs nothing from outside itself.
//
// What it measures. Each piece of text that can be seen is taken with the colour it is drawn in and the
// colours of everything behind it, laid over one another down to the page. The contrast of the two is
// worked out as WCAG 2 does. Text must reach 4.5 to 1. Large text (from 24 px, or from 18.66 px in bold)
// must reach 3 to 1, and so must the outline of a field or a button that has no fill of its own.
//
// It answers { faults, skipped, measured }: each fault with its text, both colours, the ratio, what it
// needs and where it is; how many were left out and why; and how many were measured.

/** Everything on the page, as it is shown now, whose contrast is below what it needs. Runs in the page. */
export function measure() {
  const canvas = Object.assign(document.createElement("canvas"), { width: 1, height: 1 });
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  const known = new Map();
  /** Any colour that CSS can write, as red, green, blue (0 to 255) and alpha (0 to 1). The browser does the reading. */
  const rgba = (colour) => {
    if (known.has(colour)) return known.get(colour);
    ctx.clearRect(0, 0, 1, 1);
    ctx.fillStyle = "#000";
    ctx.fillStyle = colour;
    ctx.fillRect(0, 0, 1, 1);
    const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data;
    // The canvas keeps colours multiplied by their alpha only inside; what it gives back is not.
    const got = [r, g, b, a / 255];
    known.set(colour, got);
    return got;
  };
  const over = (top, under) => {
    const a = top[3];
    return [0, 1, 2].map((i) => top[i] * a + under[i] * (1 - a)).concat(1);
  };
  const luminance = ([r, g, b]) => {
    const part = (v) => ((v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
    return 0.2126 * part(r) + 0.7152 * part(g) + 0.0722 * part(b);
  };
  const contrast = (a, b) => {
    const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (hi + 0.05) / (lo + 0.05);
  };
  const hex = (c) => `#${c.slice(0, 3).map((v) => Math.round(v).toString(16).padStart(2, "0")).join("")}`;
  const canvasColour = rgba(getComputedStyle(document.documentElement).backgroundColor)[3] > 0 ? rgba(getComputedStyle(document.documentElement).backgroundColor) : [255, 255, 255, 1];

  /** What is behind an element, and all the opacities between it and the page. `unknown` where a picture or a gradient is behind it. */
  const behind = (e) => {
    const layers = [];
    let opacity = 1;
    let unknown = false;
    for (let at = e; at && at.nodeType === 1; at = at.parentElement ?? at.getRootNode().host) {
      const s = getComputedStyle(at);
      if (s.backgroundImage !== "none") unknown = true;
      layers.push([rgba(s.backgroundColor), Number(s.opacity)]);
      opacity *= Number(s.opacity);
    }
    let colour = canvasColour;
    for (const [c, o] of layers.reverse()) colour = over([c[0], c[1], c[2], c[3] * o], colour);
    return { colour, opacity, unknown };
  };
  const shown = (e) => {
    const s = getComputedStyle(e);
    if (s.visibility !== "visible" || s.display === "none") return false;
    const r = e.getBoundingClientRect();
    // What is one pixel large, or cut to nothing, is there for a screen reader.
    if (r.width <= 1 || r.height <= 1 || s.clipPath === "inset(50%)" || s.clip === "rect(0px, 0px, 0px, 0px)") return false;
    // What is folded away in a closed fold is not shown, though the browser keeps its boxes, and its colours
    // may be those of a scheme the page had before. The fold's own line is shown.
    const fold = e.closest("details:not([open])");
    if (fold && !e.closest("summary")) return false;
    return e.getClientRects().length > 0;
  };
  const name = (e) => {
    const part = (x) => `${x.tagName.toLowerCase()}${x.id ? `#${x.id}` : ""}${[...x.classList].map((c) => `.${c}`).join("")}`;
    const up = e.parentElement && e.parentElement !== document.body ? `${part(e.parentElement)} > ` : "";
    return up + part(e);
  };

  const faults = [];
  const skipped = { "on a picture or a gradient": 0, "of a control that is switched off": 0 };
  let measured = 0;
  const seen = new Set();
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const text = n.data.trim();
    const e = n.parentElement;
    if (!text || !e || seen.has(e) || e.closest("script, style, noscript, [hidden], [data-secret]")) continue;
    seen.add(e);
    if (!shown(e) || [...(function* (x) { for (let a = x; a; a = a.parentElement) yield a; })(e)].some((a) => Number(getComputedStyle(a).opacity) === 0)) continue;
    if (e.closest(":disabled, [aria-disabled='true']")) {
      skipped["of a control that is switched off"] += 1;
      continue;
    }
    const s = getComputedStyle(e);
    const back = behind(e);
    if (back.unknown) {
      skipped["on a picture or a gradient"] += 1;
      continue;
    }
    // Text inside a drawing is filled, not coloured.
    const drawn = e.closest("svg") ? rgba(s.fill) : rgba(s.color);
    const ink = over([drawn[0], drawn[1], drawn[2], drawn[3] * back.opacity], back.colour);
    const size = parseFloat(s.fontSize);
    const large = size >= 24 || (size >= 18.66 && Number(s.fontWeight) >= 700);
    const need = large ? 3 : 4.5;
    const ratio = contrast(ink, back.colour);
    measured += 1;
    if (ratio + 0.005 < need) faults.push({ what: "text", text: text.slice(0, 50), ink: hex(ink), on: hex(back.colour), ratio: Math.round(ratio * 100) / 100, need, where: name(e) });
  }
  // What a field says while it is empty is text too.
  for (const e of document.querySelectorAll("input[placeholder], textarea[placeholder]")) {
    if (!shown(e) || e.matches(":disabled") || e.value) continue;
    const back = behind(e);
    if (back.unknown) continue;
    const s = getComputedStyle(e, "::placeholder");
    const drawn = rgba(s.color);
    const ink = over([drawn[0], drawn[1], drawn[2], drawn[3] * back.opacity * Number(s.opacity || 1)], back.colour);
    const ratio = contrast(ink, back.colour);
    measured += 1;
    if (ratio + 0.005 < 4.5) faults.push({ what: "text of an empty field", text: e.getAttribute("placeholder").slice(0, 50), ink: hex(ink), on: hex(back.colour), ratio: Math.round(ratio * 100) / 100, need: 4.5, where: name(e) });
  }
  // A field or a button without a fill of its own is found by its outline alone.
  for (const e of document.querySelectorAll("input, select, textarea, button")) {
    if (!shown(e) || e.matches(":disabled") || e.matches("[type=checkbox], [type=radio], [type=range], [type=color], [type=file]")) continue;
    const s = getComputedStyle(e);
    const back = behind(e.parentElement ?? e);
    const own = behind(e);
    if (back.unknown || own.unknown || parseFloat(s.borderTopWidth) === 0 || s.borderTopStyle === "none") continue;
    // With a fill that stands out from what is around it, the fill says where the control is.
    if (contrast(own.colour, back.colour) >= 3) continue;
    const line = rgba(s.borderTopColor);
    // A button without a line around it is a piece of text that can be pressed, and is measured as text above.
    if (line[3] === 0) continue;
    const edge = over([line[0], line[1], line[2], line[3] * own.opacity], back.colour);
    const ratio = contrast(edge, back.colour);
    measured += 1;
    if (ratio + 0.005 < 3) {
      const label = (e.getAttribute("aria-label") ?? e.getAttribute("placeholder") ?? e.textContent ?? "").trim().slice(0, 50);
      faults.push({ what: "outline", text: label || e.tagName.toLowerCase(), ink: hex(edge), on: hex(back.colour), ratio: Math.round(ratio * 100) / 100, need: 3, where: name(e) });
    }
  }
  return { faults, skipped, measured };
}
