import { describe, expect, it } from "vitest";
import { findingsFor, makeProject } from "./helpers.js";

describe("VG004 AI SDK called straight from the browser", () => {
  it("flags dangerouslyAllowBrowser anywhere in code", async () => {
    const root = makeProject({
      "lib/openai.ts":
        "export const openai = new OpenAI({\n  apiKey: key,\n  dangerously§AllowBrowser: true,\n});\n",
    });
    const findings = await findingsFor(root, "VG004");
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "high", line: 3 });
  });

  it("flags an AI client created in a file the browser loads", async () => {
    const root = makeProject({
      "components/Chat.tsx": "const client = new Anthropic({ apiKey });\n",
      "src/App.jsx": "const ai = new OpenAI();\n",
    });
    const messages = (await findingsFor(root, "VG004")).map((f) => f.message);
    expect(messages).toEqual([
      "Anthropic client created in a file the browser loads",
      "OpenAI client created in a file the browser loads",
    ]);
  });

  it("does not flag clients created on the server or with the safe default", async () => {
    const root = makeProject({
      "app/api/chat/route.ts": "const client = new Anthropic();\n",
      "server/ai.js": "const ai = new OpenAI({ dangerously§AllowBrowser: false });\n",
      "lib/llm.ts": "export const client = new OpenAI();\n",
    });
    expect(await findingsFor(root, "VG004")).toEqual([]);
  });
});
