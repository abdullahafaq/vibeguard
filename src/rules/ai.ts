import type { Finding, Rule } from "../types.js";
import { adjustForDocs, codeFiles, findingAt, LineIndex, matchAll, withoutComments } from "./util.js";

// ---------------------------------------------------------------------------------------------
// VP004: AI SDK called straight from the browser
// ---------------------------------------------------------------------------------------------

const ALLOW_BROWSER = /\bdangerouslyAllowBrowser\s*:\s*true\b/g;
/** `new OpenAI(`, `new GoogleGenAI(`, and the Vercel AI SDK helpers such as `createOpenAI(`. */
const NEW_CLIENT =
  /\bnew\s+(OpenAI|Anthropic|GoogleGenAI|GoogleGenerativeAI)\s*\(|\bcreate(OpenAI|Anthropic|GoogleGenerativeAI)\s*\(/g;
const CLIENT_NAMES: Record<string, string> = {
  GoogleGenAI: "Google AI",
  GoogleGenerativeAI: "Google AI",
};

const vp004: Rule = {
  id: "VP004",
  title: "AI SDK called straight from the browser",
  severity: "high",
  category: "ai",
  summary: "An OpenAI, Anthropic or Google AI client is created in code that runs in the browser.",
  why:
    "To call the API from the browser, your API key has to be in the browser too, where anyone can copy it " +
    "from the network tab and run up your bill. The SDKs block this by default, and the option that turns " +
    'the block off is named "dangerously" on purpose.',
  fix: [
    "Make the AI call from a server route and have the browser call your route instead.",
    "",
    "1. Create a server route, for example app/api/chat/route.ts in Next.js:",
    '     import Anthropic from "@anthropic-ai/sdk";',
    "     const client = new Anthropic(); // reads ANTHROPIC_API_KEY on the server",
    "     export async function POST(req: Request) {",
    "       const { prompt } = await req.json();",
    "       const msg = await client.messages.create({ /* model, max_tokens, messages */ });",
    "       return Response.json(msg);",
    "     }",
    '2. In the browser, call fetch("/api/chat", { method: "POST", body: ... }).',
    "3. Remove the browser option from the client and delete any key from browser code.",
    "4. Add a sign-in check and a rate limit to the route so strangers can't use it to spend your credits.",
  ].join("\n"),
  docs: "https://help.openai.com/en/articles/5112595-best-practices-for-api-key-safety",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of codeFiles(ctx)) {
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      const text = withoutComments(file.relPath, raw);
      const index = new LineIndex(raw);
      const lines = new Set<number>();
      const add = (offset: number, message: string): void => {
        const { line } = index.position(offset);
        if (lines.has(line)) return;
        lines.add(line);
        const adjusted = adjustForDocs(file.relPath, "high", message);
        findings.push(findingAt("VP004", adjusted.severity, file.relPath, index, offset, adjusted.message));
      };

      for (const match of matchAll(ALLOW_BROWSER, text)) {
        add(match.index, "dangerouslyAllowBrowser is on, so your AI key runs in the browser");
      }
      if (ctx.isClientSide(file.relPath)) {
        for (const match of matchAll(NEW_CLIENT, text)) {
          const name = match[1] ?? match[2] ?? "AI";
          add(match.index, `${CLIENT_NAMES[name] ?? name} client created in a file the browser loads`);
        }
      }
    }
    return findings;
  },
};

export const aiRules: Rule[] = [vp004];
