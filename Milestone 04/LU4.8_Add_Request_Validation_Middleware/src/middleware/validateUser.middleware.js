/**
 * Validate and sanitize the payload for POST /users.
 *
 * The middleware rejects malformed data before the controller can call the
 * service layer. It returns every discovered validation error in one 400
 * response and only calls next() for a clean payload.
 */
function validateUser(req, res, next) {
  const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body)
    ? req.body
    : {};
  const errors = [];

  const username = typeof body.username === 'string' ? body.username.trim() : body.username;
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : body.email;
  const password = body.password;
  const age = body.age;
  const role = body.role;
  const website = body.website;

  // R08 and R09: normalize before validation and before the controller runs.
  if (username !== undefined) body.username = username;
  if (email !== undefined) body.email = email;

  // R01: required fields.
  if (username === undefined || username === null || username === '') {
    errors.push('username is required');
  }
  if (email === undefined || email === null || email === '') {
    errors.push('email is required');
  }
  if (password === undefined || password === null || password === '') {
    errors.push('password is required');
  }
  if (age === undefined || age === null) {
    errors.push('age is required');
  }
  if (role === undefined || role === null || role === '') {
    errors.push('role is required');
  }

  // R02: username and password length limits.
  if (typeof username === 'string' && username.length > 0 && username.length < 3) {
    errors.push('username must be between 3 and 30 characters');
  }
  if (typeof username === 'string' && username.length > 30) {
    errors.push('username must be between 3 and 30 characters');
  }
  if (typeof password === 'string' && password.length > 0 && password.length < 6) {
    errors.push('password must be at least 6 characters');
  }

  // R03: basic email format validation.
  if (typeof email === 'string' && email.length > 0 && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    errors.push('email must be a valid email address');
  }

  // R04 and R05: age must be a number and at least 18.
  if (age !== undefined && age !== null && typeof age !== 'number') {
    errors.push('age must be a number');
  } else if (typeof age === 'number' && (!Number.isFinite(age) || age < 18)) {
    errors.push('age must be at least 18');
  }

  // R06: role is a closed enum.
  if (role !== undefined && role !== null && !['user', 'admin'].includes(role)) {
    errors.push('role must be either user or admin');
  }

  // R07: website is optional, but a supplied value must be a valid URL.
  if (website !== undefined && website !== null) {
    let validWebsite = false;
    if (typeof website === 'string' && website.trim() !== '') {
      try {
        const parsedWebsite = new URL(website);
        validWebsite = Boolean(parsedWebsite.protocol && parsedWebsite.hostname);
      } catch (_error) {
        validWebsite = false;
      }
    }
    if (!validWebsite) {
      errors.push('website must be a valid URL');
    }
  }

  // R10: password must contain at least one letter and one number.
  if (typeof password === 'string' && password.length > 0) {
    if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
      errors.push('password must contain at least one letter and one number');
    }
  }

  if (errors.length > 0) {
    return res.status(400).json({ error: 'Validation failed', details: errors });
  }

  next();
}

module.exports = validateUser;
