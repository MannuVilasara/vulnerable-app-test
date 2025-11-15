const crypto = require('crypto');

// VULNERABILITY 9: Weak hashing algorithm
function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

// VULNERABILITY 10: Using deprecated and insecure crypto
function encrypt(text, password) {
  const algorithm = 'aes-256-cbc';
  const iv = crypto.randomBytes(16); // 16 bytes for AES-256-CBC IV

  // Derive a strong key from the password using PBKDF2.
  // A unique salt is crucial. This salt will be prepended to the ciphertext.
  const salt = crypto.randomBytes(16); // 16 bytes for PBKDF2 salt
  const key = crypto.pbkdf2Sync(password, salt, 100000, 32, 'sha512'); // 32 bytes for AES-256 key

  const cipher = crypto.createCipheriv(algorithm, key, iv);
  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');

  // Concatenate IV, salt, and ciphertext in a way that can be parsed for decryption
  return iv.toString('hex') + ':' + salt.toString('hex') + ':' + encrypted;
}

// VULNERABILITY 11: Predictable random values
function generateToken() {
  return crypto.randomBytes(32).toString('hex'); // 32 bytes for a 64-character hex token
}

// VULNERABILITY 12: No rate limiting on sensitive operation
function resetPassword(userId) {
  const token = generateToken();
  console.log(`Password reset token for user ${userId}: ${token}`);
  return token;
}

module.exports = {
  hashPassword,
  encrypt,
  generateToken,
  resetPassword,
};