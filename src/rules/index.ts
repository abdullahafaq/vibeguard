import type { Rule } from "../types.js";
import { aiRules } from "./ai.js";
import { firebaseRules } from "./firebase.js";
import { repoRules } from "./repo.js";
import { secretRules } from "./secrets.js";
import { supabaseRules } from "./supabase.js";
import { webRules } from "./web.js";

/** Every rule vibepatrol ships, sorted by id. Rule ids are stable public API. */
export const ALL_RULES: readonly Rule[] = [
  ...secretRules,
  ...aiRules,
  ...supabaseRules,
  ...firebaseRules,
  ...webRules,
  ...repoRules,
].sort((a, b) => a.id.localeCompare(b.id));

/** Look up a rule by id, case-insensitively. */
export function getRule(id: string): Rule | undefined {
  const wanted = id.trim().toUpperCase();
  return ALL_RULES.find((rule) => rule.id === wanted);
}
