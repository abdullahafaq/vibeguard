// @ts-nocheck
// biome-ignore-all lint: sample project for the scanner, not real code
// biome-ignore-all format: sample project for the scanner, not real code
import { pgTable, serial, text } from "drizzle-orm/pg-core";

export const things = pgTable("things", {
  id: serial("id").primaryKey(),
  body: text("body"),
}).enableRLS();
