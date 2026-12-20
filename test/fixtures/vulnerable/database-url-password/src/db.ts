// @ts-nocheck
// biome-ignore-all lint: sample project for the scanner, not real code
// biome-ignore-all format: sample project for the scanner, not real code
import { Pool } from "pg";

export const pool = new Pool({
  connectionString: "postgresql://app_user:abcdefgh01234567Zz9Yy@db.fakeprojectref.supabase.co:5432/postgres",
});
