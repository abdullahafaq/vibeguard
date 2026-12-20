// biome-ignore-all lint: sample project for the scanner, not real code
// biome-ignore-all format: sample project for the scanner, not real code
export function find(db, id) {
  return db.query("SELECT * FROM orders WHERE id = " + id);
}
