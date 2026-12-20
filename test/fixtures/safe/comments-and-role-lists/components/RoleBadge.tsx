// @ts-nocheck
// biome-ignore-all lint: sample project for the scanner, not real code
// biome-ignore-all format: sample project for the scanner, not real code
"use client";
// users with role service_role bypass RLS, never show this badge to them
const ROLES = ['anon', 'authenticated', 'service_role'];

export function RoleBadge({ role }: { role: string }) {
  /* service_role is a Postgres role name, not a key */
  return <span>{ROLES.includes(role) ? role : "unknown"}</span>;
}
