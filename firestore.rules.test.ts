// Payload-First Security TDD specification for Firestore Rules (AI Code Risk Analyzer).
// Verifies the "Dirty Dozen" adversarial payloads against firestore.rules when run
// under @firebase/rules-unit-testing with the Firestore Emulator.

export const DIRTY_DOZEN_CASES = [
  { name: 'unauthenticated_read_scan', path: '/users/userA/scans/scan_1', expect: 'PERMISSION_DENIED' },
  { name: 'unverified_email_create_profile', path: '/users/userA', expect: 'PERMISSION_DENIED' },
  { name: 'cross_user_read_scan', path: '/users/userA/scans/scan_1', expect: 'PERMISSION_DENIED' },
  { name: 'cross_user_read_pii', path: '/users/userA/private/info', expect: 'PERMISSION_DENIED' },
  { name: 'owner_id_spoofing', path: '/users/userB/scans/scan_1', payload: { ownerId: 'userA' }, expect: 'PERMISSION_DENIED' },
  { name: 'shadow_field_injection', path: '/users/userA', payload: { uid: 'userA', isAdmin: true }, expect: 'PERMISSION_DENIED' },
  { name: 'oversized_code_field', path: '/users/userA/scans/scan_1', payload: { code: 'x'.repeat(50001) }, expect: 'PERMISSION_DENIED' },
  { name: 'spoofed_created_at', path: '/users/userA/scans/scan_1', payload: { createdAt: '1999-01-01T00:00:00Z' }, expect: 'PERMISSION_DENIED' },
  { name: 'immutable_owner_update', path: '/users/userA/scans/scan_1', payload: { ownerId: 'userB' }, expect: 'PERMISSION_DENIED' },
  { name: 'invalid_risk_level_enum', path: '/users/userA/scans/scan_1', payload: { riskLevel: 'Bogus' }, expect: 'PERMISSION_DENIED' },
  { name: 'poisoned_document_id', path: `/users/userA/scans/${'a'.repeat(200)}`, expect: 'PERMISSION_DENIED' },
  { name: 'unbounded_vuln_list', path: '/users/userA/scans/scan_1', payload: { resultMap: { vulnerabilities: new Array(201).fill({}) } }, expect: 'PERMISSION_DENIED' },
];
