import { existsSync, readFileSync } from "node:fs";
import { basename, extname, join } from "node:path";

/**
 * "Does this file end up in the browser?"
 *
 * This is a deliberately simple heuristic, not a bundler. It is used to make messages more
 * specific ("...in a file the browser loads") and to decide a few rules (VP004, VP006) that only
 * matter for browser code. The order of checks:
 *
 * 1. Only JavaScript-family files can be client-side (.js .jsx .ts .tsx .mjs .cjs .vue .svelte
 *    .astro .html). Python, Go, SQL and so on never are.
 * 2. Server markers win: a folder called api/, server/ or functions/ (which covers
 *    supabase/functions), a file named *.server.* or +server.*, a Next.js route.ts or
 *    middleware.ts, a *.config.* file, or a file that starts with "use server".
 * 3. A file containing the "use client" directive is client-side.
 * 4. In a Next.js project, a file in the top-level app/ or src/app/ folder (the App Router) is a
 *    Server Component unless it has "use client", so it is not client-side.
 * 5. Files under app/, pages/, components/ (including src/components/) or public/ are client-side.
 * 6. Any .jsx, .tsx, .vue or .svelte file is client-side.
 * 7. In a Vite or Create React App project, everything under src/ is client-side.
 */

const CLIENT_CAPABLE_EXTS = new Set([
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".mjs",
  ".cjs",
  ".vue",
  ".svelte",
  ".astro",
  ".html",
  ".htm",
]);

const COMPONENT_EXTS = new Set([".jsx", ".tsx", ".vue", ".svelte"]);
const SERVER_DIRS = new Set(["api", "server", "functions"]);
const CLIENT_DIRS = new Set(["app", "pages", "components", "public"]);

export interface ClientSideOptions {
  /** True for Vite and Create React App projects, where all of src/ is shipped to the browser. */
  frontendSrc?: boolean;
  /** True for Next.js projects, where files in app/ are Server Components unless marked "use client". */
  nextApp?: boolean;
}

const USE_CLIENT = /^\s*(?:(?:\/\/[^\n]*|\/\*[\s\S]*?\*\/)\s*)*["']use client["']/;
const USE_SERVER = /^\s*(?:(?:\/\/[^\n]*|\/\*[\s\S]*?\*\/)\s*)*["']use server["']/;

/** Best guess at whether a file is shipped to the browser. See the module comment for the rules. */
export function isClientSide(relPath: string, content = "", options: ClientSideOptions = {}): boolean {
  const ext = extname(relPath).toLowerCase();
  if (!CLIENT_CAPABLE_EXTS.has(ext)) return false;

  const segments = relPath.split("/");
  const dirs = segments.slice(0, -1);
  const name = basename(relPath).toLowerCase();

  // Server markers always win.
  if (dirs.some((dir) => SERVER_DIRS.has(dir))) return false;
  if (name.includes(".server.") || name.startsWith("+server.")) return false;
  if (/^(?:route|middleware)\.[cm]?[jt]sx?$/.test(name)) return false;
  if (/\.config\.[cm]?[jt]s$/.test(name)) return false;
  const head = content.slice(0, 2000);
  if (USE_SERVER.test(head)) return false;

  if (USE_CLIENT.test(head)) return true;
  if (options.nextApp && (dirs[0] === "app" || (dirs[0] === "src" && dirs[1] === "app"))) return false;
  if (dirs.some((dir) => CLIENT_DIRS.has(dir))) return true;
  if (COMPONENT_EXTS.has(ext)) return true;
  if (options.frontendSrc && dirs[0] === "src") return true;
  return false;
}

/** True if the project looks like a Vite or Create React App project. */
export function detectFrontendSrc(root: string): boolean {
  for (const name of [
    "vite.config.ts",
    "vite.config.js",
    "vite.config.mjs",
    "vite.config.mts",
    "vite.config.cjs",
  ]) {
    if (existsSync(join(root, name))) return true;
  }
  const pkgPath = join(root, "package.json");
  if (!existsSync(pkgPath)) return false;
  try {
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as Record<string, unknown>;
    const deps = {
      ...(pkg.dependencies as Record<string, string> | undefined),
      ...(pkg.devDependencies as Record<string, string> | undefined),
    };
    return "vite" in deps || "react-scripts" in deps;
  } catch {
    return false;
  }
}

/** True if the project looks like a Next.js project: `next` in package.json or a next.config file. */
export function detectNextApp(root: string): boolean {
  for (const ext of ["js", "mjs", "cjs", "ts", "mts"]) {
    if (existsSync(join(root, `next.config.${ext}`))) return true;
  }
  const pkgPath = join(root, "package.json");
  if (!existsSync(pkgPath)) return false;
  try {
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as Record<string, unknown>;
    const deps = {
      ...(pkg.dependencies as Record<string, string> | undefined),
      ...(pkg.devDependencies as Record<string, string> | undefined),
    };
    return "next" in deps;
  } catch {
    return false;
  }
}
