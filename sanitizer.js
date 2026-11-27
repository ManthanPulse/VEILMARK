/**
 * PII Sanitizer Engine - Core Detection, Validation, and Redaction
 * 100% Client-Side - Zero Network Calls
 */

(function (global) {
  'use strict';

  // --- Luhn Algorithm Validator for Credit Cards ---
  function isValidLuhn(str) {
    const digits = str.replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19) return false;
    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let digit = parseInt(digits.charAt(i), 10);
      if (shouldDouble) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  // --- Verhoeff Algorithm for Aadhaar Validation ---
  const Verhoeff = {
    d: [
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
      [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
      [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
      [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
      [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
      [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
      [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
      [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
      [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
      [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
    ],
    p: [
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
      [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
      [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
      [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
      [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
      [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
      [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
      [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]
    ],
    validate: function (numStr) {
      const digits = numStr.replace(/\D/g, '');
      if (digits.length !== 12) return false;
      let c = 0;
      const reversed = digits.split('').reverse();
      for (let i = 0; i < reversed.length; i++) {
        c = Verhoeff.d[c][Verhoeff.p[i % 8][parseInt(reversed[i], 10)]];
      }
      return c === 0;
    }
  };

  // --- Category Definitions and Priorities ---
  const CATEGORIES = {
    CREDIT_CARD: {
      id: 'CREDIT_CARD',
      name: 'Credit Card',
      label: 'Credit Card',
      color: '#ef4444',
      badgeClass: 'badge-credit-card',
      priority: 1,
      pseudoPrefix: 'CARD'
    },
    EMAIL: {
      id: 'EMAIL',
      name: 'Email Address',
      label: 'Email',
      color: '#3b82f6',
      badgeClass: 'badge-email',
      priority: 2,
      pseudoPrefix: 'EMAIL'
    },
    IP_ADDRESS: {
      id: 'IP_ADDRESS',
      name: 'IP Address',
      label: 'IP Address',
      color: '#8b5cf6',
      badgeClass: 'badge-ip',
      priority: 3,
      pseudoPrefix: 'IP'
    },
    PAN: {
      id: 'PAN',
      name: 'Indian PAN',
      label: 'PAN',
      color: '#f59e0b',
      badgeClass: 'badge-pan',
      priority: 4,
      pseudoPrefix: 'PAN'
    },
    AADHAAR: {
      id: 'AADHAAR',
      name: 'Aadhaar Number',
      label: 'Aadhaar',
      color: '#06b6d4',
      badgeClass: 'badge-aadhaar',
      priority: 5,
      pseudoPrefix: 'AADHAAR'
    },
    PHONE: {
      id: 'PHONE',
      name: 'Phone Number',
      label: 'Phone',
      color: '#10b981',
      badgeClass: 'badge-phone',
      priority: 6,
      pseudoPrefix: 'PHONE'
    }
  };

  // --- Normalization helper for consistent pseudonymization ---
  function getNormalizedKey(type, rawValue) {
    const trimmed = rawValue.trim();
    switch (type) {
      case 'EMAIL':
        return trimmed.toLowerCase();
      case 'CREDIT_CARD':
      case 'AADHAAR':
        return trimmed.replace(/\D/g, '');
      case 'PHONE':
        // Normalize phone: strip spaces, dashes, brackets, standardize +91 / 0
        let p = trimmed.replace(/[\s().-]/g, '');
        if (p.startsWith('+91')) p = p.slice(3);
        else if (p.startsWith('91') && p.length === 12) p = p.slice(2);
        else if (p.startsWith('0') && p.length === 11) p = p.slice(1);
        return p;
      case 'PAN':
        return trimmed.toUpperCase();
      case 'IP_ADDRESS':
        return trimmed.toLowerCase();
      default:
        return trimmed;
    }
  }

  // --- Masking Generators ---
  function maskFull(match) {
    return `[REDACTED]`;
  }

  function maskPartial(match) {
    const raw = match.raw;
    switch (match.type) {
      case 'CREDIT_CARD': {
        const digits = raw.replace(/\D/g, '');
        const last4 = digits.slice(-4);
        if (raw.includes('-')) {
          return `••••-••••-••••-${last4}`;
        } else if (raw.includes(' ')) {
          return `•••• •••• •••• ${last4}`;
        }
        return `••••••••••••${last4}`;
      }
      case 'AADHAAR': {
        const digits = raw.replace(/\D/g, '');
        const last4 = digits.slice(-4);
        if (raw.includes('-')) {
          return `••••-••••-${last4}`;
        } else if (raw.includes(' ')) {
          return `•••• •••• ${last4}`;
        }
        return `••••••••${last4}`;
      }
      case 'EMAIL': {
        const parts = raw.split('@');
        if (parts.length === 2) {
          const user = parts[0];
          const domain = parts[1];
          let maskedUser = '***';
          if (user.length === 1) {
            maskedUser = '*';
          } else if (user.length === 2) {
            maskedUser = user[0] + '*';
          } else {
            maskedUser = user[0] + '***' + user[user.length - 1];
          }
          return `${maskedUser}@${domain}`;
        }
        return '***@***.***';
      }
      case 'PHONE': {
        const digitsOnly = raw.replace(/\D/g, '');
        const last4 = digitsOnly.slice(-4);
        // Preserve international code if present
        if (raw.trim().startsWith('+91')) {
          return `+91 ••••• •${last4}`;
        } else if (raw.trim().startsWith('+')) {
          const plusCodeMatch = raw.match(/^\+\d{1,3}/);
          const prefix = plusCodeMatch ? plusCodeMatch[0] : '+';
          return `${prefix} •••-•••-${last4}`;
        } else if (raw.includes('-')) {
          return `•••-•••-${last4}`;
        } else if (raw.includes(' ')) {
          return `••••• ${last4}`;
        }
        return `••••••${last4}`;
      }
      case 'PAN': {
        const pan = raw.toUpperCase().trim();
        if (pan.length === 10) {
          // Preserve 4th character (entity status) and last character (checksum)
          // e.g. AB***4567Z or A****...
          return `${pan.slice(0, 2)}*****${pan.slice(-2)}`;
        }
        return `*****${pan.slice(-4)}`;
      }
      case 'IP_ADDRESS': {
        if (raw.includes('.')) {
          // IPv4: preserve first two octets
          const octets = raw.split('.');
          if (octets.length === 4) {
            return `${octets[0]}.${octets[1]}.*.*`;
          }
        } else if (raw.includes(':')) {
          // IPv6: preserve first segment
          const segs = raw.split(':');
          return `${segs[0]}:****:****:****`;
        }
        return '***.***.*.*';
      }
      default:
        return '[REDACTED]';
    }
  }

  // --- Pattern Finders ---

  // 1. Credit Cards: 13-19 digits, standard spacing or dash patterns, Luhn check
  function findCreditCards(text) {
    const results = [];
    // Matches 13-19 digits formatted with spaces/dashes or continuous
    const regex = /\b(?:\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}|\d{4}[ -]\d{6}[ -]\d{4,5}|\d{13,19})\b/g;
    let match;
    while ((match = regex.exec(text)) !== null) {
      const candidate = match[0];
      const digitsOnly = candidate.replace(/\D/g, '');
      if (digitsOnly.length >= 13 && digitsOnly.length <= 19) {
        if (isValidLuhn(digitsOnly)) {
          results.push({
            start: match.index,
            end: match.index + candidate.length,
            raw: candidate,
            type: 'CREDIT_CARD'
          });
        }
      }
    }
    return results;
  }

  // 2. Email Addresses: RFC 5322 compatible common forms
  function findEmails(text) {
    const results = [];
    // Match standard email pattern
    const regex = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
    let match;
    while ((match = regex.exec(text)) !== null) {
      let raw = match[0];
      let start = match.index;
      // Strip trailing punctuation like dot or comma if matched inadvertently
      while (raw.endsWith('.') || raw.endsWith(',') || raw.endsWith(';')) {
        raw = raw.slice(0, -1);
      }
      results.push({
        start: start,
        end: start + raw.length,
        raw: raw,
        type: 'EMAIL'
      });
    }
    return results;
  }

  // 3. IP Addresses: IPv4 and IPv6
  function findIPAddresses(text) {
    const results = [];
    // IPv4: strict octets 0-255 with boundary checks
    const ipv4Regex = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
    let match;
    while ((match = ipv4Regex.exec(text)) !== null) {
      const raw = match[0];
      const start = match.index;
      // Avoid matching version strings like v1.0.0.0 or 1.2.3.4.5
      const prevChar = start > 0 ? text[start - 1] : '';
      const nextChar = start + raw.length < text.length ? text[start + raw.length] : '';
      if (prevChar === '.' || prevChar === '/' || nextChar === '.' || nextChar === '/') {
        continue;
      }
      results.push({
        start: start,
        end: start + raw.length,
        raw: raw,
        type: 'IP_ADDRESS'
      });
    }

    // IPv6: standard 8 groups, compressed ::1, or fe80::
    const ipv6Regex = /(?:(?<=[\s,;(]|^)::1(?=[\s,;.)]|$))|\b(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}\b|\b(?:[a-fA-F0-9]{1,4}:){1,7}:[a-fA-F0-9]{1,4}\b|\b(?:[a-fA-F0-9]{1,4}:){1,6}:(?:[a-fA-F0-9]{1,4}:){1,1}[a-fA-F0-9]{1,4}\b|\bfe80::[a-fA-F0-9]{1,4}\b/gi;
    while ((match = ipv6Regex.exec(text)) !== null) {
      results.push({
        start: match.index,
        end: match.index + match[0].length,
        raw: match[0],
        type: 'IP_ADDRESS'
      });
    }

    return results;
  }

  // 4. Indian PAN: 5 letters + 4 digits + 1 letter (e.g. ABCDE1234F or AAAPA1234F)
  function findPANs(text) {
    const results = [];
    const regex = /\b[A-Za-z]{5}[0-9]{4}[A-Za-z]\b/g;
    let match;
    while ((match = regex.exec(text)) !== null) {
      const raw = match[0];
      results.push({
        start: match.index,
        end: match.index + raw.length,
        raw: raw,
        type: 'PAN'
      });
    }
    return results;
  }

  // 5. Aadhaar Numbers: 12 digits, first digit 2-9, formatted as 3 blocks of 4 or 12 continuous digits
  function findAadhaars(text) {
    const results = [];
    // Explicit 4-4-4 format: 2-9xxx xxxx xxxx or 2-9xxx-xxxx-xxxx
    const regexFormatted = /\b[2-9]\d{3}[ -]\d{4}[ -]\d{4}\b/g;
    let match;
    while ((match = regexFormatted.exec(text)) !== null) {
      const raw = match[0];
      const digits = raw.replace(/\D/g, '');
      // Verhoeff validation check or format confirmation
      const isVerhoeffValid = Verhoeff.validate(digits);
      results.push({
        start: match.index,
        end: match.index + raw.length,
        raw: raw,
        type: 'AADHAAR',
        isVerhoeffValid: isVerhoeffValid
      });
    }

    // Continuous 12 digits: require Verhoeff check to avoid catching random 12-digit numbers/timestamps
    const regexContinuous = /\b[2-9]\d{11}\b/g;
    while ((match = regexContinuous.exec(text)) !== null) {
      const raw = match[0];
      if (Verhoeff.validate(raw)) {
        results.push({
          start: match.index,
          end: match.index + raw.length,
          raw: raw,
          type: 'AADHAAR',
          isVerhoeffValid: true
        });
      }
    }

    return results;
  }

  // 6. Phone Numbers: Indian (+91, 10-digit mobile starting with 6-9) & International formats
  function findPhoneNumbers(text) {
    const results = [];

    // Indian numbers: +91 98765 43210, +91-9876543210, 09876543210, 9876543210, or formatted
    const indianRegex = /(?:\+91[\s.-]?|91[\s.-]?|0)?[6-9]\d{4}[\s.-]?\d{5}\b|(?:\+91[\s.-]?|91[\s.-]?|0)?[6-9]\d{2}[\s.-]?\d{3}[\s.-]?\d{4}\b/g;
    let match;
    while ((match = indianRegex.exec(text)) !== null) {
      const raw = match[0];
      const digitsOnly = raw.replace(/\D/g, '');
      // Check length: Indian numbers have 10 digits (or 11 with leading 0, 12 with 91)
      if (digitsOnly.length >= 10 && digitsOnly.length <= 12) {
        // Guard against dates like 2026-11-27 or timestamps
        const start = match.index;
        const prev = start > 0 ? text[start - 1] : '';
        if (prev !== '-' && prev !== '/') {
          results.push({
            start: start,
            end: start + raw.length,
            raw: raw,
            type: 'PHONE'
          });
        }
      }
    }

    // International formats: e.g. +1 (555) 234-5678, +44 20 7946 0958, (800) 555-0199
    const intlRegex = /\b\+?[1-9]\d{0,2}[\s.-]?(?:\(\d{2,4}\)|\d{2,4})[\s.-]?\d{3,4}[\s.-]?\d{3,4}\b/g;
    while ((match = intlRegex.exec(text)) !== null) {
      const raw = match[0];
      const digitsOnly = raw.replace(/\D/g, '');
      if (digitsOnly.length >= 10 && digitsOnly.length <= 15) {
        results.push({
          start: match.index,
          end: match.index + raw.length,
          raw: raw,
          type: 'PHONE'
        });
      }
    }

    return results;
  }

  // --- Main Detector Class ---
  class PIISanitizer {
    constructor() {
      this.sessionPseudoMap = new Map();
      this.categoryCounters = {
        EMAIL: 0,
        PHONE: 0,
        IP_ADDRESS: 0,
        PAN: 0,
        AADHAAR: 0,
        CREDIT_CARD: 0
      };
    }

    // Reset pseudonym mapping for a brand new session
    resetSession() {
      this.sessionPseudoMap.clear();
      for (const key in this.categoryCounters) {
        this.categoryCounters[key] = 0;
      }
    }

    // Detect all candidate PII entities in the text
    detectCandidates(text) {
      if (!text || typeof text !== 'string') return [];

      const candidates = [
        ...findCreditCards(text),
        ...findEmails(text),
        ...findIPAddresses(text),
        ...findPANs(text),
        ...findAadhaars(text),
        ...findPhoneNumbers(text)
      ];

      return candidates;
    }

    // Resolve overlaps deterministically:
    // 1. Sort by start index ascending.
    // 2. Longer length first.
    // 3. Higher category priority first (Credit Card > Email > IP > PAN > Aadhaar > Phone).
    // 4. Greedily accept non-overlapping spans.
    resolveOverlaps(candidates) {
      const sorted = [...candidates].sort((a, b) => {
        if (a.start !== b.start) return a.start - b.start;
        const lenA = a.end - a.start;
        const lenB = b.end - b.start;
        if (lenA !== lenB) return lenB - lenA; // longer first
        const prioA = CATEGORIES[a.type]?.priority || 99;
        const prioB = CATEGORIES[b.type]?.priority || 99;
        return prioA - prioB;
      });

      const accepted = [];
      let lastEnd = -1;

      for (const item of sorted) {
        if (item.start >= lastEnd) {
          accepted.push(item);
          lastEnd = item.end;
        }
      }

      // Final sort strictly by start index
      accepted.sort((a, b) => a.start - b.start);
      return accepted;
    }

    // Generate pseudonym for a match preserving consistency across session
    getPseudonym(match) {
      const category = CATEGORIES[match.type];
      const prefix = category ? category.pseudoPrefix : 'PII';
      const normKey = `${match.type}:${getNormalizedKey(match.type, match.raw)}`;

      if (this.sessionPseudoMap.has(normKey)) {
        return this.sessionPseudoMap.get(normKey);
      }

      this.categoryCounters[match.type] = (this.categoryCounters[match.type] || 0) + 1;
      const count = this.categoryCounters[match.type];
      const paddedCount = count < 10 ? `0${count}` : `${count}`;
      const placeholder = `${prefix}_${paddedCount}`;

      this.sessionPseudoMap.set(normKey, placeholder);
      return placeholder;
    }

    // Sanitize text based on selected mode: 'full' | 'partial' | 'pseudo'
    sanitize(text, mode = 'full') {
      if (!text || typeof text !== 'string') {
        return {
          sanitizedText: '',
          matches: [],
          counts: {
            EMAIL: 0,
            PHONE: 0,
            IP_ADDRESS: 0,
            PAN: 0,
            AADHAAR: 0,
            CREDIT_CARD: 0,
            TOTAL: 0
          },
          highlightRanges: []
        };
      }

      const rawCandidates = this.detectCandidates(text);
      const matches = this.resolveOverlaps(rawCandidates);

      const counts = {
        EMAIL: 0,
        PHONE: 0,
        IP_ADDRESS: 0,
        PAN: 0,
        AADHAAR: 0,
        CREDIT_CARD: 0,
        TOTAL: matches.length
      };

      for (const m of matches) {
        if (counts[m.type] !== undefined) {
          counts[m.type]++;
        }
      }

      let sanitizedText = '';
      let lastIndex = 0;
      const highlightRanges = [];

      for (let i = 0; i < matches.length; i++) {
        const m = matches[i];
        // Append unchanged text before match
        sanitizedText += text.slice(lastIndex, m.start);

        let replacement = '';
        if (mode === 'full') {
          replacement = maskFull(m);
        } else if (mode === 'partial') {
          replacement = maskPartial(m);
        } else if (mode === 'pseudo') {
          replacement = this.getPseudonym(m);
        } else {
          replacement = maskFull(m);
        }

        const sanitizedStart = sanitizedText.length;
        sanitizedText += replacement;
        const sanitizedEnd = sanitizedText.length;

        highlightRanges.push({
          id: `match-${i}`,
          type: m.type,
          category: CATEGORIES[m.type],
          raw: m.raw,
          replacement: replacement,
          originalRange: [m.start, m.end],
          sanitizedRange: [sanitizedStart, sanitizedEnd]
        });

        lastIndex = m.end;
      }

      sanitizedText += text.slice(lastIndex);

      return {
        sanitizedText,
        matches,
        counts,
        highlightRanges
      };
    }
  }

  // Export to global scope
  global.PIISanitizer = PIISanitizer;
  global.PII_CATEGORIES = CATEGORIES;
  global.isValidLuhn = isValidLuhn;
  global.Verhoeff = Verhoeff;

})(typeof window !== 'undefined' ? window : global);
