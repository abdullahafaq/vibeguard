import { describe, expect, it } from "vitest";
import { detectFrontendSrc, isClientSide } from "../src/context.js";
import { makeProject } from "./helpers.js";

describe("isClientSide", () => {
  it("treats components, pages, app and public files as client-side", () => {
    expect(isClientSide("components/Button.ts")).toBe(true);
    expect(isClientSide("src/components/Nav.js")).toBe(true);
    expect(isClientSide("app/page.ts")).toBe(true);
    expect(isClientSide("pages/index.js")).toBe(true);
    expect(isClientSide("public/script.js")).toBe(true);
  });

  it("treats component file types as client-side", () => {
    expect(isClientSide("lib/Widget.tsx")).toBe(true);
    expect(isClientSide("lib/Widget.jsx")).toBe(true);
    expect(isClientSide("ui/Card.vue")).toBe(true);
    expect(isClientSide("ui/Card.svelte")).toBe(true);
  });

  it("lets server markers win", () => {
    expect(isClientSide("app/api/chat/route.ts")).toBe(false);
    expect(isClientSide("pages/api/hello.ts")).toBe(false);
    expect(isClientSide("server/index.ts")).toBe(false);
    expect(isClientSide("supabase/functions/hello/index.ts")).toBe(false);
    expect(isClientSide("app/actions/data.server.ts")).toBe(false);
    expect(isClientSide("src/routes/+server.ts")).toBe(false);
    expect(isClientSide("app/dashboard/route.ts")).toBe(false);
    expect(isClientSide("middleware.ts")).toBe(false);
    expect(isClientSide("components/next.config.js")).toBe(false);
    expect(isClientSide("app/actions.ts", '"use server";\nexport async function save() {}')).toBe(false);
  });

  it('respects the "use client" directive', () => {
    expect(isClientSide("lib/hooks.ts", '"use client";\nexport const x = 1;')).toBe(true);
    expect(isClientSide("lib/hooks.ts", "// comment\n'use client'\n")).toBe(true);
    expect(isClientSide("lib/hooks.ts", 'import x from "y";\n"use client";')).toBe(false);
  });

  it("never treats non-JavaScript files as client-side", () => {
    expect(isClientSide("app/main.py")).toBe(false);
    expect(isClientSide("components/schema.sql")).toBe(false);
  });

  it("treats all of src/ as client-side in Vite and CRA projects only", () => {
    expect(isClientSide("src/lib/api.ts")).toBe(false);
    expect(isClientSide("src/lib/api.ts", "", { frontendSrc: true })).toBe(true);
    expect(isClientSide("src/server/api.ts", "", { frontendSrc: true })).toBe(false);
  });
});

describe("detectFrontendSrc", () => {
  it("spots Vite and Create React App projects", () => {
    expect(detectFrontendSrc(makeProject({ "vite.config.ts": "export default {}" }))).toBe(true);
    expect(detectFrontendSrc(makeProject({ "package.json": '{"devDependencies":{"vite":"^6.0.0"}}' }))).toBe(
      true,
    );
    expect(
      detectFrontendSrc(makeProject({ "package.json": '{"dependencies":{"react-scripts":"5.0.1"}}' })),
    ).toBe(true);
    expect(detectFrontendSrc(makeProject({ "package.json": '{"dependencies":{"next":"15.0.0"}}' }))).toBe(
      false,
    );
    expect(detectFrontendSrc(makeProject({ "package.json": "not json" }))).toBe(false);
  });
});
