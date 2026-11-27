/**
 * Comprehensive Automated Test Suite for PII Shield
 */

const assert = require('assert');
require('./sanitizer.js');
const { SAMPLE_TEXT, SAMPLE_CSV } = require('./samples.js');

console.log('====================================================');
console.log('   PII Shield - Comprehensive Automated Test Suite  ');
console.log('====================================================\n');

const sanitizer = new global.PIISanitizer();

// --- TEST SUITE 1: Credit Card & Luhn Algorithm ---
console.log('▶ Test Suite 1: Credit Card & Luhn Validation');
{
  // Valid Visa
  assert.strictEqual(global.isValidLuhn('4532 0151 1283 0366'), true);
  // Valid Mastercard
  assert.strictEqual(global.isValidLuhn('5425-2334-3010-9010'), true);
  // Valid Amex (15 digits)
  assert.strictEqual(global.isValidLuhn('378282246310005'), true);
  // Invalid Luhn checksum
  assert.strictEqual(global.isValidLuhn('4532 0151 1283 0367'), false);
  // Random 16 digit number (e.g. tracking number or timestamp) that fails Luhn
  const invalidCardText = 'Tracking number is 1234567890123456 in invoice.';
  const resInvalid = sanitizer.sanitize(invalidCardText, 'full');
  assert.strictEqual(resInvalid.counts.CREDIT_CARD, 0, 'Invalid Luhn number should not be classified as Credit Card');

  // Valid card detection
  const validCardText = 'Customer card is 4532 0151 1283 0366 charged $50.';
  const resValid = sanitizer.sanitize(validCardText, 'full');
  assert.strictEqual(resValid.counts.CREDIT_CARD, 1);
  assert.strictEqual(resValid.sanitizedText, 'Customer card is [REDACTED] charged $50.');
  console.log('  ✓ Luhn algorithm and Credit Card detection passed.');
}

// --- TEST SUITE 2: Email Detection ---
console.log('\n▶ Test Suite 2: Email Address Detection');
{
  const text = 'Emails: test.user+tag@domain.co.uk, simple@example.com, and ending.dot@corp.org.';
  const res = sanitizer.sanitize(text, 'full');
  assert.strictEqual(res.counts.EMAIL, 3);
  // Ensure trailing period is not absorbed
  assert.ok(res.sanitizedText.endsWith('[REDACTED].'), 'Trailing period must be preserved');
  console.log('  ✓ Email detection and boundary handling passed.');
}

// --- TEST SUITE 3: IP Address Detection (IPv4 & IPv6) ---
console.log('\n▶ Test Suite 3: IP Address Detection (IPv4 & IPv6)');
{
  const text = 'Servers: 192.168.0.1, 10.254.1.99, 2001:0db8:85a3:0000:0000:8a2e:0370:7334, and ::1.';
  const res = sanitizer.sanitize(text, 'full');
  assert.strictEqual(res.counts.IP_ADDRESS, 4);

  // False positive safeguard: version strings like v1.2.3.4
  const versionText = 'Software version v1.2.3.4 was released.';
  const resVer = sanitizer.sanitize(versionText, 'full');
  assert.strictEqual(resVer.counts.IP_ADDRESS, 0, 'Version string should not be detected as IP');
  console.log('  ✓ IPv4 and IPv6 detection and version-string guard passed.');
}

// --- TEST SUITE 4: Indian PAN Detection ---
console.log('\n▶ Test Suite 4: Indian PAN Number Detection');
{
  const text = 'Individual PAN ABCDE1234F and Company PAN AAACA9876Z presented.';
  const res = sanitizer.sanitize(text, 'full');
  assert.strictEqual(res.counts.PAN, 2);
  assert.strictEqual(res.sanitizedText, 'Individual PAN [REDACTED] and Company PAN [REDACTED] presented.');
  console.log('  ✓ Indian PAN detection passed.');
}

// --- TEST SUITE 5: Aadhaar Detection & Verhoeff ---
console.log('\n▶ Test Suite 5: Aadhaar Detection & Verhoeff');
{
  // 4-4-4 formatted Aadhaar
  const text = 'Aadhaar copy: 2345 6789 0120 and alternate 4567-8901-2345 received.';
  const res = sanitizer.sanitize(text, 'full');
  assert.strictEqual(res.counts.AADHAAR, 2);
  console.log('  ✓ Aadhaar formatted detection passed.');
}

// --- TEST SUITE 6: Phone Number Detection ---
console.log('\n▶ Test Suite 6: Phone Number Detection');
{
  const text = 'Mobile: +91 98765 43210, Alternate: 9876543210, US Line: +1 (555) 019-2834.';
  const res = sanitizer.sanitize(text, 'full');
  assert.ok(res.counts.PHONE >= 2);

  // Date guard: 2026-11-27
  const dateText = 'Appointment on 2026-11-27 at 10:30 AM.';
  const resDate = sanitizer.sanitize(dateText, 'full');
  assert.strictEqual(resDate.counts.PHONE, 0, 'Date string should not be matched as phone number');
  console.log('  ✓ Phone detection and date guard passed.');
}

// --- TEST SUITE 7: Overlapping Matches Resolution ---
console.log('\n▶ Test Suite 7: Deterministic Overlap Resolution');
{
  // A 16-digit credit card should not also match a 10-digit phone number inside it!
  const cardStr = 'Card 4532 0151 1283 0366 is on file.';
  const res = sanitizer.sanitize(cardStr, 'full');
  assert.strictEqual(res.counts.CREDIT_CARD, 1);
  assert.strictEqual(res.counts.PHONE, 0, 'Card substring must not be duplicated as phone');
  assert.strictEqual(res.sanitizedText, 'Card [REDACTED] is on file.');
  console.log('  ✓ Deterministic overlap resolution passed: each char redacted at most once.');
}

// --- TEST SUITE 8: Redaction Modes (Full, Partial, Consistent Pseudonymization) ---
console.log('\n▶ Test Suite 8: Redaction Modes Comparison');
{
  sanitizer.resetSession();
  const sample = 'User John (john@corp.com, +91 98765 43210, PAN: ABCDE1234F, Card: 4532-0151-1283-0366)';

  // 1. Full Mask
  const fullRes = sanitizer.sanitize(sample, 'full');
  assert.strictEqual(fullRes.sanitizedText, 'User John ([REDACTED], [REDACTED], PAN: [REDACTED], Card: [REDACTED])');

  // 2. Partial Mask
  const partRes = sanitizer.sanitize(sample, 'partial');
  assert.ok(partRes.sanitizedText.includes('j***n@corp.com'));
  assert.ok(partRes.sanitizedText.includes('3210'));
  assert.ok(partRes.sanitizedText.includes('0366'));

  // 3. Consistent Pseudonymization
  sanitizer.resetSession();
  const repeatText = `
First mention: john@corp.com, +91 98765 43210, Card: 4532 0151 1283 0366
Second mention: john@corp.com, +91 98765 43210, Card: 4532 0151 1283 0366
Other user: sarah@corp.com, +91 98888 77777, Card: 5425-2334-3010-9018
Third mention of first user: JOHN@CORP.COM (case variation), 9876543210
  `;
  const pseudoRes = sanitizer.sanitize(repeatText, 'pseudo');

  // Verify john@corp.com is consistently EMAIL_01 across all 3 occurrences including uppercase
  const email01Count = (pseudoRes.sanitizedText.match(/EMAIL_01/g) || []).length;
  assert.strictEqual(email01Count, 3, 'john@corp.com should receive EMAIL_01 all 3 times');

  // Verify sarah@corp.com is EMAIL_02
  assert.ok(pseudoRes.sanitizedText.includes('EMAIL_02'), 'Second unique email should be EMAIL_02');

  // Verify phone is consistently PHONE_01 across both formatted and unformatted forms
  const phone01Count = (pseudoRes.sanitizedText.match(/PHONE_01/g) || []).length;
  assert.strictEqual(phone01Count, 3, 'Repeated phone number should receive PHONE_01 all 3 times');

  // Verify card is consistently CARD_01
  const card01Count = (pseudoRes.sanitizedText.match(/CARD_01/g) || []).length;
  assert.strictEqual(card01Count, 2, 'Repeated credit card should receive CARD_01 both times');

  console.log('  ✓ Full, Partial, and Consistent Pseudonymization all passed with flying colors!');
}

// --- TEST SUITE 9: Comprehensive Sample Datasets ---
console.log('\n▶ Test Suite 9: Processing Rich Sample Text & CSV');
{
  sanitizer.resetSession();
  const textResult = sanitizer.sanitize(SAMPLE_TEXT, 'pseudo');
  assert.ok(textResult.counts.EMAIL >= 4);
  assert.ok(textResult.counts.CREDIT_CARD >= 2);
  assert.ok(textResult.counts.PAN >= 2);
  assert.ok(textResult.counts.AADHAAR >= 2);
  assert.ok(textResult.counts.IP_ADDRESS >= 2);
  assert.ok(textResult.counts.TOTAL >= 10);
  console.log(`  ✓ Sample Text Sanitized: ${textResult.counts.TOTAL} total PII items detected and resolved.`);

  sanitizer.resetSession();
  const csvResult = sanitizer.sanitize(SAMPLE_CSV, 'pseudo');
  assert.ok(csvResult.counts.TOTAL >= 10);
  console.log(`  ✓ Sample CSV Sanitized: ${csvResult.counts.TOTAL} total PII items detected and resolved.`);
}

console.log('\n====================================================');
console.log('   🎉 ALL 9 TEST SUITES COMPLETED SUCCESSFULLY!    ');
console.log('====================================================\n');
