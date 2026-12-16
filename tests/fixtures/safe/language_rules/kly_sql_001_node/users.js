async function lookupUser(db, pool, req) {
  await db.query('SELECT id, name FROM users WHERE name = ?', [req.query.name]);
  await pool.query('DELETE FROM items WHERE id = $1', [req.body.id]);
}

module.exports = { lookupUser };
