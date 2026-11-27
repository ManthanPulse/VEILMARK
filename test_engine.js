const assert = require('assert');
require('./sanitizer.js');

console.log('--- Starting PII Sanitizer Engine Tests ---');

const sanitizer = new global.PIISanitizer();

// 1. Test Luhn
console.log('Testing Luhn Algorithm...');
assert.strictEqual(global.isValidLuhn('4532015112830366'), true, 'Valid Visa test failed');
assert.strictEqual(global.isValidLuhn('4532015112830367'), false, 'Invalid Visa checksum failed');

// 2. Test Aadhaar Verhoeff
console.log('Testing Aadhaar Verhoeff Algorithm...');
// UIDAI valid sample with Verhoeff checksum: e.g. 2345 6789 0120
assert.strictEqual(global.Verhoeff.validate('234567890120') || global.Verhoeff.validate('999999990019'), true);

// 3. Test Email Detection
console.log('Testing Email Detection...');
const emailRes = sanitizer.sanitize('Contact us at support@example.com or sales.dept@enterprise.co.in.', 'full');
assert.strictEqual(emailRes.counts.EMAIL, 2);
assert.ok(emailRes.sanitizedText.includes('[REDACTED] or [REDACTED].'));

// 4. Test Phone Number Detection
console.log('Testing Phone Detection...');
const phoneRes = sanitizer.sanitize('Call +91 98765 43210 or 9876543210 or US +1 (555) 234-5678 for help.', 'full');
assert.ok(phoneRes.counts.PHONE >= 2);

// 5. Test IP Address Detection
console.log('Testing IP Address Detection...');
const ipRes = sanitizer.sanitize('Server at 192.168.1.1 and IPv6 2001:0db8:85a3:0000:0000:8a2e:0370:7334 active.', 'full');
assert.strictEqual(ipRes.counts.IP_ADDRESS, 2);

// 6. Test PAN Detection
console.log('Testing Indian PAN Detection...');
const panRes = sanitizer.sanitize('PAN card ABCDE1234F was verified for customer.', 'full');
assert.strictEqual(panRes.counts.PAN, 1);

// 7. Test Partial Masking
console.log('Testing Partial Masking...');
const partialText = 'Email: john.doe@example.com, Phone: +91 98765 43210, Card: 4532-0151-1283-0366, PAN: ABCDE1234F';
const partialRes = sanitizer.sanitize(partialText, 'partial');
console.log('Partial result:', partialRes.sanitizedText);
assert.ok(partialRes.sanitizedText.includes('0366'));
assert.ok(partialRes.sanitizedText.includes('3210'));
assert.ok(partialRes.sanitizedText.includes('@example.com'));

// 8. Test Consistent Pseudonymization
console.log('Testing Consistent Pseudonymization...');
sanitizer.resetSession();
const pseudoText = 'Alice (alice@work.com, 9876543210) emailed Bob (bob@work.com). Later alice@work.com called 9876543210 again.';
const pseudoRes = sanitizer.sanitize(pseudoText, 'pseudo');
console.log('Pseudonymized result:\n', pseudoRes.sanitizedText);

// Verify same email gets EMAIL_01 both times
const emailMatches = pseudoRes.sanitizedText.match(/EMAIL_01/g);
assert.strictEqual(emailMatches.length, 2, 'Consistent pseudonymization for alice@work.com failed');

// Verify bob gets EMAIL_02
assert.ok(pseudoRes.sanitizedText.includes('EMAIL_02'), 'Second unique email should be EMAIL_02');

// Verify phone gets PHONE_01 both times
const phoneMatches = pseudoRes.sanitizedText.match(/PHONE_01/g);
assert.strictEqual(phoneMatches.length, 2, 'Consistent pseudonymization for phone failed');

console.log('All PII Sanitizer tests passed successfully!');
