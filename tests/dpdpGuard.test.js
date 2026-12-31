import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DPDPMemoryGuard,
  AGE_STATUS,
  LIFECYCLE_STATE,
  PartitionedVectorVault,
  maskPII
} from '../src/index.js';

test('maskPII detects Indian Aadhaar, PAN, Phone, Email, UPI and multi-subject tags', () => {
  const sample =
    'Verify KYC for customer:priya_verma Aadhaar 2345 6789 0123 PAN ABCDE1234F phone +91 9876543210 email priya@example.com UPI priya@okicici';
  const res = maskPII(sample, { subjectId: 'user_rahul', mode: 'redact' });

  assert.equal(res.findings.length, 5);
  assert.ok(res.redactedLogText.includes('[REDACTED:AADHAAR]'));
  assert.ok(res.redactedLogText.includes('[REDACTED:PAN]'));
  assert.ok(res.redactedLogText.includes('[REDACTED:PHONE]'));
  assert.ok(res.redactedLogText.includes('[REDACTED:EMAIL]'));
  assert.ok(res.redactedLogText.includes('[REDACTED:UPI_ID]'));
  assert.deepEqual(res.subjectIds.sort(), ['priya_verma', 'user_rahul']);
});

test('PartitionedVectorVault rejects unkeyed embeddings without subjectIds or purposeId', () => {
  const vault = new PartitionedVectorVault();
  assert.throws(
    () =>
      vault.upsertChunk({
        chunkId: 'c1',
        subjectIds: [],
        purposeId: 'support_rag',
        noticeVersion: 'v1',
        text: 'hello'
      }),
    /subjectIds array is mandatory/
  );
  assert.throws(
    () =>
      vault.upsertChunk({
        chunkId: 'c2',
        subjectIds: ['u1'],
        purposeId: '',
        noticeVersion: 'v1',
        text: 'hello'
      }),
    /purposeId and noticeVersion are mandatory/
  );
});

test('Sec 9 Under-18 Zero-Memory Mode blocks persistent storage even when VPC is present (unless Rule 12 exempt)', () => {
  const guard = new DPDPMemoryGuard();
  guard.registerConsent({
    subjectId: 'minor_aarav',
    purposeId: 'ai_tutor',
    noticeVersion: 'notice_2027_v1',
    ageStatus: AGE_STATUS.VERIFIED_MINOR_VPC,
    vpcToken: 'digilocker_vpc_8821',
    rule12Exempt: false
  });

  const out = guard.ingestInteraction({
    subjectId: 'minor_aarav',
    purposeId: 'ai_tutor',
    promptText: 'My phone is 9876543210 and I struggle with quadratic equations.'
  });

  assert.equal(out.storedInMemory, false);
  assert.equal(out.policy.mode, 'ZERO_MEMORY_EPHEMERAL');
  assert.equal(guard.vectorVault.chunks.size, 0);
  assert.ok(out.maskedPromptForLLM.includes('[REDACTED:PHONE]'));
});

test('Multi-subject ticket lineage purges shared chunk when referenced third party requests erasure', () => {
  const guard = new DPDPMemoryGuard();
  guard.registerConsent({
    subjectId: 'agent_rahul',
    purposeId: 'support_rag',
    noticeVersion: 'notice_2027_v1',
    ageStatus: AGE_STATUS.VERIFIED_ADULT
  });
  guard.registerConsent({
    subjectId: 'priya_verma',
    purposeId: 'support_rag',
    noticeVersion: 'notice_2027_v1',
    ageStatus: AGE_STATUS.VERIFIED_ADULT
  });

  const ing = guard.ingestInteraction({
    subjectId: 'agent_rahul',
    purposeId: 'support_rag',
    promptText: 'Escalating refund ticket for customer:priya_verma email priya.v@gmail.com regarding UPI payout.'
  });

  assert.equal(ing.storedInMemory, true);
  assert.deepEqual(ing.subjectIdsDetected.sort(), ['agent_rahul', 'priya_verma']);

  // Both Rahul and Priya can retrieve before erasure; snapshot taken before erasure
  const preQuery = guard.retrieveContext({
    subjectId: 'agent_rahul',
    purposeId: 'support_rag',
    queryText: 'UPI payout refund ticket'
  });
  assert.equal(preQuery.hits.length, 1);
  assert.ok(preQuery.hits[0].detokenizedText.includes('priya.v@gmail.com'));

  const snapshot = guard.createSnapshot();

  // Priya requests erasure -> chunk referencing Priya is purged immediately even though Rahul uploaded it
  const receipt = guard.executeErasure({ subjectId: 'priya_verma' });
  assert.ok(receipt.states.includes(LIFECYCLE_STATE.ERASURE_VERIFIED));
  assert.equal(receipt.purgedVectorChunks.length, 1);
  assert.equal(guard.vectorVault.chunks.size, 0);

  // Backup restore MUST NOT resurrect the erased chunk
  const restoreRes = guard.restoreSnapshot(snapshot);
  assert.equal(restoreRes.restored, 0);
  assert.equal(restoreRes.blockedByTombstone, 1);
  assert.equal(guard.vectorVault.chunks.size, 0);
});

test('Sec 6(6) withdrawal locks namespace instantly while Rule 6(1)(e)/8(3) 1-year security logs remain quarantined', () => {
  const guard = new DPDPMemoryGuard();
  guard.registerConsent({
    subjectId: 'user_neha',
    purposeId: 'wealth_copilot',
    noticeVersion: 'notice_2027_v2',
    ageStatus: AGE_STATUS.VERIFIED_ADULT
  });

  guard.ingestInteraction({
    subjectId: 'user_neha',
    purposeId: 'wealth_copilot',
    promptText: 'Check my PAN ABCDE1234F tax harvesting limit for FY26.'
  });

  const withdrawRes = guard.withdrawConsent({
    subjectId: 'user_neha',
    purposeId: 'wealth_copilot'
  });
  assert.equal(withdrawRes.state, LIFECYCLE_STATE.PROCESSING_STOPPED);
  assert.ok(withdrawRes.accessDisableMs >= 0);

  // Retrieval is immediately blocked
  const afterWithdraw = guard.retrieveContext({
    subjectId: 'user_neha',
    purposeId: 'wealth_copilot',
    queryText: 'tax harvesting PAN'
  });
  assert.equal(afterWithdraw.allowed, false);
  assert.equal(afterWithdraw.hits.length, 0);

  // Cascade erasure cleans vectors + vault key, while preserving 1-year quarantined security logs
  const receipt = guard.executeErasure({ subjectId: 'user_neha', purposeId: 'wealth_copilot' });
  assert.equal(receipt.vaultKeyDestroyed, true);
  assert.equal(receipt.destroyedTokensCount, 1);
  assert.ok(receipt.quarantinedStatutoryLogsCount >= 2);
  assert.ok(receipt.states.includes(LIFECYCLE_STATE.LEGALLY_RETAINED_LOGS));
});
