/**
 * DPDP-Native AI Memory Lifecycle Engine
 * Coordinates:
 *   Layer 1: Consent & Age Gate (Sec 5, 6, 9)
 *   Layer 2: PII Pre-Masking Proxy & Vault (Sec 8(5))
 *   Layer 3: Subject- & Purpose-Partitioned Vector Memory (Sec 6(6), 8(7), 12)
 *   Layer 4: Quarantined 1-Year Security Logs (Rule 6(1)(e), Rule 8(3)) & Lifecycle Receipts
 */

import { PIIVault, maskPII } from './piiMasker.js';
import { ConsentGate } from './consentGate.js';
import { PartitionedVectorVault } from './partitionedVault.js';

export const LIFECYCLE_STATE = Object.freeze({
  REQUEST_RECEIVED: 'REQUEST_RECEIVED',
  PROCESSING_STOPPED: 'PROCESSING_STOPPED',
  ERASURE_VERIFIED: 'ERASURE_VERIFIED',
  LEGALLY_RETAINED_LOGS: 'LEGALLY_RETAINED_LOGS'
});

export class DPDPMemoryGuard {
  constructor({ oneYearRetentionDays = 365, rule14GrievanceSlaDays = 90 } = {}) {
    this.piiVault = new PIIVault();
    this.consentGate = new ConsentGate();
    this.vectorVault = new PartitionedVectorVault();
    this.oneYearRetentionDays = oneYearRetentionDays;
    this.rule14GrievanceSlaDays = rule14GrievanceSlaDays;

    // Isolated compliance log store (NEVER queried by RAG or fed to training)
    this.quarantinedSecurityLogs = [];
    // Immutable lifecycle receipts
    this.erasureReceipts = [];
    // Separate Rule 14 grievance workflow tracker
    this.grievances = [];
    this._seq = 0;
  }

  _nextId(prefix) {
    this._seq += 1;
    return `${prefix}_${String(this._seq).padStart(4, '0')}`;
  }

  _writeQuarantinedLog(eventType, subjectId, purposeId, redactedDetails) {
    const now = new Date();
    const retainUntil = new Date(now.getTime() + this.oneYearRetentionDays * 86400 * 1000);
    const entry = {
      logId: this._nextId('qlog'),
      eventType,
      subjectId,
      purposeId,
      details: redactedDetails,
      createdAt: now.toISOString(),
      retainUntil: retainUntil.toISOString(),
      ruleBasis: 'Rule 6(1)(e) & Rule 8(3) (1-Year Quarantined Security/Processing Log)',
      isolatedFromAI: true
    };
    this.quarantinedSecurityLogs.push(entry);
    return entry;
  }

  registerConsent(params) {
    const rec = this.consentGate.registerConsent(params);
    this._writeQuarantinedLog('CONSENT_RECORDED', params.subjectId, params.purposeId, {
      noticeVersion: params.noticeVersion,
      ageStatus: params.ageStatus
    });
    return rec;
  }

  /**
   * Processes an incoming AI prompt/document through Layers 1–4.
   */
  ingestInteraction({ subjectId, purposeId, promptText }) {
    const policy = this.consentGate.evaluateMemoryPolicy(subjectId, purposeId);
    const masked = maskPII(promptText, {
      subjectId,
      vault: policy.allowPersistentMemory ? this.piiVault : null,
      mode: policy.allowPersistentMemory ? 'vault' : 'redact'
    });

    const securityLog = this._writeQuarantinedLog('INTERACTION_PROCESSED', subjectId, purposeId, {
      mode: policy.mode,
      piiFindingsCount: masked.findings.length,
      redactedPreview: masked.redactedLogText
    });

    if (!policy.allowPersistentMemory) {
      return {
        storedInMemory: false,
        policy,
        maskedPromptForLLM: masked.redactedLogText,
        piiFindings: masked.findings,
        subjectIdsDetected: masked.subjectIds,
        securityLogId: securityLog.logId
      };
    }

    const consentRec = this.consentGate.records.get(`${subjectId}::${purposeId}`);
    const chunkId = this._nextId('chk');
    const storageResult = this.vectorVault.upsertChunk({
      chunkId,
      subjectIds: masked.subjectIds,
      primarySubjectId: subjectId,
      purposeId,
      noticeVersion: consentRec.noticeVersion,
      text: masked.maskedText
    });

    return {
      storedInMemory: storageResult.stored,
      chunkId,
      policy,
      maskedPromptForLLM: masked.maskedText,
      piiFindings: masked.findings,
      subjectIdsDetected: masked.subjectIds,
      vectorDims: storageResult.vectorDims || 0,
      securityLogId: securityLog.logId
    };
  }

  retrieveContext({ subjectId, purposeId, queryText, topK = 3 }) {
    const policy = this.consentGate.evaluateMemoryPolicy(subjectId, purposeId);
    if (!policy.allowPersistentMemory) {
      return { allowed: false, mode: policy.mode, reason: policy.reason, hits: [] };
    }
    const hits = this.vectorVault.query({ subjectId, purposeId, queryText, topK });
    return {
      allowed: true,
      mode: policy.mode,
      hits: hits.map((h) => ({
        ...h,
        detokenizedText: this.piiVault.detokenize(subjectId, h.text)
      }))
    };
  }

  /**
   * Sec 6(6) Withdrawal: Immediate sub-second cessation of processing & namespace access disable.
   */
  withdrawConsent({ subjectId, purposeId }) {
    const t0 = performance.now();
    const res = this.consentGate.withdrawConsent(subjectId, purposeId);
    const lock = this.vectorVault.disableNamespace(subjectId, purposeId);
    const elapsedMs = Number((performance.now() - t0).toFixed(3));

    const log = this._writeQuarantinedLog('CONSENT_WITHDRAWN', subjectId, purposeId, {
      state: LIFECYCLE_STATE.PROCESSING_STOPPED,
      namespaceDisableMs: elapsedMs
    });

    return {
      found: res.found,
      state: LIFECYCLE_STATE.PROCESSING_STOPPED,
      namespaceLock: lock,
      accessDisableMs: elapsedMs,
      securityLogId: log.logId
    };
  }

  /**
   * Sec 8(7) / Sec 12 Cascade Erasure:
   * Purges all vectors (including multi-subject mentions), destroys vault keys,
   * writes non-revival tombstones, and preserves quarantined 1-year security logs.
   */
  executeErasure({ subjectId, purposeId = null, reason = 'Sec 8(7) / Sec 12 Erasure Request' }) {
    const receiptId = this._nextId('rcpt');
    const states = [LIFECYCLE_STATE.REQUEST_RECEIVED];

    if (purposeId) {
      this.consentGate.withdrawConsent(subjectId, purposeId);
    } else {
      for (const rec of this.consentGate.records.values()) {
        if (rec.subjectId === subjectId) {
          this.consentGate.withdrawConsent(subjectId, rec.purposeId);
          this.vectorVault.disableNamespace(subjectId, rec.purposeId);
        }
      }
    }
    states.push(LIFECYCLE_STATE.PROCESSING_STOPPED);

    const purgeRes = this.vectorVault.purgeSubject(subjectId, { purposeId, reason });
    const vaultRes = this.piiVault.destroySubjectKey(subjectId);
    states.push(LIFECYCLE_STATE.ERASURE_VERIFIED);

    const retainedLogCount = this.quarantinedSecurityLogs.filter((l) => l.subjectId === subjectId).length;
    if (retainedLogCount > 0) {
      states.push(LIFECYCLE_STATE.LEGALLY_RETAINED_LOGS);
    }

    const receipt = {
      receiptId,
      subjectId,
      purposeId: purposeId || 'ALL_PURPOSES',
      states,
      purgedVectorChunks: purgeRes.purgedChunkIds,
      vaultKeyDestroyed: vaultRes.destroyed,
      destroyedTokensCount: vaultRes.tokenCount,
      quarantinedStatutoryLogsCount: retainedLogCount,
      tombstonesWritten: purgeRes.purgedChunkIds.length,
      completedAt: new Date().toISOString()
    };

    this.erasureReceipts.push(receipt);
    this._writeQuarantinedLog('ERASURE_COMPLETED', subjectId, purposeId || 'ALL', {
      receiptId,
      purgedCount: purgeRes.purgedChunkIds.length
    });

    return receipt;
  }

  /**
   * Separate Rule 14 Grievance Queue (90-day statutory ceiling) distinct from Sec 6(6) cessation.
   */
  fileGrievance({ subjectId, summary }) {
    const now = new Date();
    const slaDeadline = new Date(now.getTime() + this.rule14GrievanceSlaDays * 86400 * 1000);
    const grievance = {
      grievanceId: this._nextId('grv'),
      subjectId,
      summary,
      status: 'OPEN',
      createdAt: now.toISOString(),
      slaDeadline: slaDeadline.toISOString(),
      ruleBasis: 'Rule 14 (Max 90-day grievance response window)'
    };
    this.grievances.push(grievance);
    return grievance;
  }

  createSnapshot() {
    return Array.from(this.vectorVault.chunks.values()).map((c) => ({
      chunkId: c.chunkId,
      subjectIds: [...c.subjectIds],
      primarySubjectId: c.primarySubjectId,
      purposeId: c.purposeId,
      noticeVersion: c.noticeVersion,
      text: c.text,
      createdAt: c.createdAt
    }));
  }

  restoreSnapshot(snapshotChunks) {
    return this.vectorVault.restoreFromBackup(snapshotChunks);
  }
}
