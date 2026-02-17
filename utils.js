const bcrypt = require('bcrypt');

async function verify(pool, regc, password) {
  try {
    const query = 'SELECT regc, password FROM users WHERE regc = ?';
    const [results] = await pool.promise().execute(query, [regc]);

    if (results.length === 0) {
      return false;
    }

    const user = results[0];
    const match = await bcrypt.compare(password, user.password);

    return match;
  } catch (err) {
    return false
  }
}

async function hash(password) {
  const hashP = await bcrypt.hash(password, 10);
  return hashP;
}

async function compare(pass, hash) {
  return await bcrypt.compare(pass, hash);
}

async function generateRegc(pool) {
  async function generate() {
    const num = Math.floor(10000 + Math.random() * 90000);
    const query = "SELECT regc FROM users WHERE regc = ?";
    const [rows] = await pool.promise().execute(query, [num]);
    if (rows.length > 0) return generate();
    return num;
  }
  return await generate();
}

module.exports = {
  hash,
  compare,
  verify,
  generateRegc
};
