// biome-ignore-all lint: sample project for the scanner, not real code
// biome-ignore-all format: sample project for the scanner, not real code
export async function findUser(db, name) {
  const sql = `SELECT * FROM users WHERE name = '${name}'`;
  return db.all(sql);
}
