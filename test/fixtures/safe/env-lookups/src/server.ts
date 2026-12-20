// @ts-nocheck
// biome-ignore-all lint: sample project for the scanner, not real code
// biome-ignore-all format: sample project for the scanner, not real code
import jwt from "jsonwebtoken";
import { Pool } from "pg";

const password = process.env.DB_PASSWORD;
export const pool = new Pool({ connectionString: process.env.DATABASE_URL, password });
export const sign = (id: string) => jwt.sign({ id }, process.env.JWT_SECRET as string);
