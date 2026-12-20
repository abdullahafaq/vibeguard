// @ts-nocheck
// biome-ignore-all lint: sample project for the scanner, not real code
// biome-ignore-all format: sample project for the scanner, not real code
import OpenAI from "openai";

const client = new OpenAI({ apiKey: "", dangerouslyAllowBrowser: true });

export const Assistant = () => <p>{String(!!client)}</p>;
