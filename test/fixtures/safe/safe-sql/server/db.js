// biome-ignore-all lint: sample project for the scanner, not real code
// biome-ignore-all format: sample project for the scanner, not real code
export function find(db, id) {
  return db.query("SELECT * FROM orders WHERE id = $1", [id]);
}
export function marks(db, ids) {
  const placeholders = ids.map(() => "?").join(",");
  const sql = `SELECT * FROM orders WHERE id IN (${placeholders})`;
  return db.all(sql, ids);
}
