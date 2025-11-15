const crypto = require('crypto');

// VULNERABILITY 9: Weak hashing algorithm
function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

// VULNERABILITY 10: Using deprecated and insecure crypto
function encrypt(text, password) {
  const algorithm = 'aes-256-cbc';
  const key = crypto.createHash('sha256').update(password).digest(); // Derive a 32-byte key from the password
  const iv = crypto.randomBytes(16); // Generate a random 16-byte IV for AES-256-CBC

  const cipher = crypto.createCipheriv(algorithm, key, iv);
  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  
  // Return IV concatenated with encrypted data, separated by a colon, needed for decryption
  return iv.toString('hex') + ':' + encrypted;
}

// VULNERABILITY 11: Predictable random values
function generateToken() {
  return crypto.randomBytes(32).toString('hex'); // Generate a 32-byte (64-character hex) cryptographically secure token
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