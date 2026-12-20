// biome-ignore-all lint: sample project for the scanner, not real code
// biome-ignore-all format: sample project for the scanner, not real code
import DOMPurify from "dompurify";

export function show(el, html, text) {
  el.insertAdjacentHTML("beforeend", "<hr>");
  el.insertAdjacentHTML("beforeend", DOMPurify.sanitize(html));
  el.textContent = text;
}
