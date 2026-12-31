import { DPDPMemoryGuard, AGE_STATUS } from '../src/index.js';

const guard = new DPDPMemoryGuard();

console.log('=== DPDP-Memory-Guard Live CLI Demo ===\n');

// 1. Register verified adult consent
guard.registerConsent({
  subjectId: 'user_ananya',
  purposeId: 'fintech_support',
  noticeVersion: 'dpdp_notice_v2027.1',
  ageStatus: AGE_STATUS.VERIFIED_ADULT
});

// 2. Ingest a prompt containing Indian PII & third-party reference
const ingest = guard.ingestInteraction({
  subjectId: 'user_ananya',
  purposeId: 'fintech_support',
  promptText:
    'Hi, my Aadhaar 2345 6789 0123 and PAN ABCDE1234F failed eKYC while transferring to customer:rohan_mehta via ananya@okicici.'
});
console.log('1) Ingested Prompt (Masked for LLM):', ingest.maskedPromptForLLM);
console.log('   Linked Subjects:', ingest.subjectIdsDetected);

// 3. Under-18 Minor check (Sec 9)
guard.registerConsent({
  subjectId: 'minor_kabir',
  purposeId: 'edtech_tutor',
  noticeVersion: 'dpdp_notice_v2027.1',
  ageStatus: AGE_STATUS.VERIFIED_MINOR_VPC,
  vpcToken: 'digilocker_token_9941',
  rule12Exempt: false
});
const minorOut = guard.ingestInteraction({
  subjectId: 'minor_kabir',
  purposeId: 'edtech_tutor',
  promptText: 'Explain Newton second law. Call me at 9876543210.'
});
console.log('\n2) Minor Mode Policy:', minorOut.policy.mode, '| Stored in Memory:', minorOut.storedInMemory);

// 4. Take snapshot, withdraw consent, execute erasure, test backup restore
const snapshot = guard.createSnapshot();
const withdraw = guard.withdrawConsent({ subjectId: 'user_ananya', purposeId: 'fintech_support' });
console.log('\n3) Sec 6(6) Access Disabled in:', withdraw.accessDisableMs, 'ms');

const receipt = guard.executeErasure({ subjectId: 'user_ananya', purposeId: 'fintech_support' });
console.log('4) Sec 12 Erasure Receipt:', JSON.stringify(receipt, null, 2));

const restore = guard.restoreSnapshot(snapshot);
console.log('\n5) Backup Restore Test:', restore);
