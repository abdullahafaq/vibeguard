import { describe, expect, it } from "vitest";
import { maskEnvLine, maskIn, maskSecret, redact } from "../src/mask.js";
import { fakeToken } from "./helpers.js";

describe("maskSecret", () => {
  it("keeps the known prefix and the last 4 characters", () => {
    const key = `${"sk-"}${"ant-"}api03-${fakeToken(60)}3f2a`;
    expect(maskSecret(key)).toBe("sk-ant-••••••••3f2a");
  });

  it("handles other providers", () => {
    expect(maskSecret(`${"sk_"}${"live_"}${fakeToken(24)}9a9a`)).toBe("sk_live_••••••••9a9a");
    expect(maskSecret(`${"gh"}${"p_"}${fakeToken(36)}`)).toMatch(/^ghp_••••••••.{4}$/);
    expect(maskSecret(`${"AK"}${"IA"}ABCDEFGH12345678`)).toBe("AKIA••••••••5678");
  });

  it("hides short values completely", () => {
    expect(maskSecret("changeme")).toBe("••••••••");
    expect(maskSecret(`${"sk-"}short123`)).toBe("sk-••••••••");
  });

  it("masks unknown values but keeps the last 4 when long enough", () => {
    expect(maskSecret("averylongunknownsecretvalue1234")).toBe("••••••••1234");
  });
});

describe("maskIn and redact", () => {
  it("maskIn replaces every copy of a secret", () => {
    const secret = `${fakeToken(20)}WXYZ`;
    expect(maskIn(`a=${secret}; b=${secret}`, secret)).toBe("a=••••••••WXYZ; b=••••••••WXYZ");
  });

  it("redact masks anything secret-shaped in a line", () => {
    const key = `${"sk-"}${"proj-"}${fakeToken(40)}`;
    const line = `fetch(url, { headers: { Authorization: "Bearer ${key}" } })`;
    const out = redact(line);
    expect(out).not.toContain(key);
    expect(out).toContain("sk-proj-••••••••");
  });

  it("redact leaves normal code alone", () => {
    const line = "const total = items.reduce((a, b) => a + b, 0);";
    expect(redact(line)).toBe(line);
  });
});

describe("maskEnvLine", () => {
  it("masks the value and keeps the name", () => {
    expect(maskEnvLine(`OPENAI_API_KEY=${"sk-"}${"proj-"}${fakeToken(40)}abcd`)).toBe(
      "OPENAI_API_KEY=sk-proj-••••••••abcd",
    );
  });

  it("keeps quotes and export, and leaves empty values alone", () => {
    expect(maskEnvLine('export SECRET="changeme"')).toBe('export SECRET="••••••••"');
    expect(maskEnvLine("EMPTY=")).toBe("EMPTY=");
  });
});
