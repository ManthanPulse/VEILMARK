/**
 * Comprehensive PII Sample Datasets
 * Includes all 6 supported PII categories with repeated values for consistent pseudonymization.
 */

const SAMPLE_TEXT = `INCIDENT REPORT & CUSTOMER COMPLIANCE AUDIT
Ticket ID: SEC-2026-9481
Date: 2026-11-27
Assigned Security Officer: Elena Vance

--- CUSTOMER & ESCALATION CONTACTS ---
Primary Customer:
  Name: Rajesh Kumar
  Email: rajesh.kumar@fintechsolutions.co.in
  Mobile: +91 98765 43210
  Alternate Mobile: 9876543210
  PAN Number: ABCDE1234F
  Aadhaar Number: 2345 6789 0124
  Registered Address IP: 192.168.1.105

Secondary Contact / Authorized Representative:
  Name: Priya Sharma
  Email: priya.sharma@apexcorp.com
  Mobile: +1 (555) 019-2834
  PAN Number: BNZPK4921K
  Aadhaar Number: 4567-8901-2341
  Office Network Gateway: 10.0.4.12
  IPv6 Server Node: 2001:0db8:85a3:0000:0000:8a2e:0370:7334

--- TRANSACTION & BILLING RECORDS ---
Billing Account Holder: Rajesh Kumar
Registered Billing Email: rajesh.kumar@fintechsolutions.co.in
Emergency Callback Phone: +91 98765 43210

Payment Method 1 (Primary Corporate Visa):
  Card Number: 4532 0151 1283 0366
  Cardholder: Rajesh Kumar
  Associated PAN: ABCDE1234F

Payment Method 2 (Backup Mastercard):
  Card Number: 5425-2334-3010-9010
  Cardholder: Priya Sharma
  Billing Inquiries: priya.sharma@apexcorp.com

Audit Notes:
Customer rajesh.kumar@fintechsolutions.co.in requested identity verification for card 4532 0151 1283 0366.
Confirmation SMS was dispatched to +91 98765 43210.
Secondary notification forwarded to priya.sharma@apexcorp.com and callback made to +1 (555) 019-2834.
Traffic originated from client host 192.168.1.105 and backend node 2001:0db8:85a3:0000:0000:8a2e:0370:7334.
`;

const SAMPLE_CSV = `id,full_name,email,phone_number,ip_address,pan_number,aadhaar_number,credit_card
101,Rajesh Kumar,rajesh.kumar@fintechsolutions.co.in,+91 98765 43210,192.168.1.105,ABCDE1234F,2345 6789 0124,4532 0151 1283 0366
102,Priya Sharma,priya.sharma@apexcorp.com,+1 (555) 019-2834,10.0.4.12,BNZPK4921K,4567-8901-2341,5425-2334-3010-9010
103,Amit Verma,amit.verma@globaltech.org,+91-9876543210,172.16.254.1,AAAPA9999Z,9999 9999 0019,4000 1234 5678 9017
104,Rajesh Kumar (Repeat),rajesh.kumar@fintechsolutions.co.in,+91 98765 43210,192.168.1.105,ABCDE1234F,2345 6789 0124,4532 0151 1283 0366
105,Priya Sharma (Repeat),priya.sharma@apexcorp.com,+1 (555) 019-2834,10.0.4.12,BNZPK4921K,4567-8901-2341,5425-2334-3010-9010
`;

if (typeof window !== 'undefined') {
  window.SAMPLE_TEXT = SAMPLE_TEXT;
  window.SAMPLE_CSV = SAMPLE_CSV;
}
if (typeof global !== 'undefined') {
  global.SAMPLE_TEXT = SAMPLE_TEXT;
  global.SAMPLE_CSV = SAMPLE_CSV;
}
if (typeof module !== 'undefined') {
  module.exports = { SAMPLE_TEXT, SAMPLE_CSV };
}
