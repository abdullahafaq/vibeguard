// biome-ignore-all lint: sample project for the scanner, not real code
// biome-ignore-all format: sample project for the scanner, not real code
export function show(el, html, text) {
  el.insertAdjacentHTML("beforeend", html);
  document.write(text);
}
