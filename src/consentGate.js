/**
 * Consent & Age Verification Gate (DPDP Act Sections 5, 6, 9 & Rules 3, 10, 12)
 */

export const AGE_STATUS = Object.freeze({
  VERIFIED_ADULT: 'verified_adult',
  VERIFIED_MINOR_VPC: 'verified_minor_vpc',
  UNVERIFIED: 'unverified'
});

export class ConsentGate {
  constructor() {
    // Map<string, { subjectId, purposeId, noticeVersion, ageStatus, vpcToken, rule12Exempt, active, updatedAt }>
    this.records = new Map();
  }

  _key(subjectId, purposeId) {
    return `${subjectId}::${purposeId}`;
  }

  registerConsent({
    subjectId,
    purposeId,
    noticeVersion,
    ageStatus = AGE_STATUS.UNVERIFIED,
    vpcToken = null,
    rule12Exempt = false,
    allowPersonalization = true
  }) {
    if (!subjectId || !purposeId || !noticeVersion) {
      throw new Error('Sec 5/Rule 3 violation: subjectId, purposeId, and noticeVersion are mandatory.');
    }

    const record = {
      subjectId,
      purposeId,
      noticeVersion,
      ageStatus,
      vpcToken,
      rule12Exempt,
      allowPersonalization,
      active: true,
      grantedAt: new Date().toISOString(),
      withdrawnAt: null
    };
    this.records.set(this._key(subjectId, purposeId), record);
    return record;
  }

  withdrawConsent(subjectId, purposeId) {
    const rec = this.records.get(this._key(subjectId, purposeId));
    if (!rec) {
      return { found: false };
    }
    rec.active = false;
    rec.withdrawnAt = new Date().toISOString();
    return { found: true, record: rec };
  }

  /**
   * Evaluates whether persistent AI memory & retrieval is permitted under Sec 6 & Sec 9.
   * Note: Under Sec 9(3), parental consent (VPC) does NOT permit behavioral tracking or
   * persistent profiling of under-18s unless a narrow Rule 12 / Fourth Schedule exemption applies.
   */
  evaluateMemoryPolicy(subjectId, purposeId) {
    const rec = this.records.get(this._key(subjectId, purposeId));
    if (!rec) {
      return {
        allowPersistentMemory: false,
        mode: 'ZERO_MEMORY_EPHEMERAL',
        reason: 'No valid Sec 5/6 consent record found.'
      };
    }

    if (!rec.active) {
      return {
        allowPersistentMemory: false,
        mode: 'PROCESSING_STOPPED',
        reason: `Consent withdrawn at ${rec.withdrawnAt} (Sec 6(6)).`
      };
    }

    if (rec.ageStatus === AGE_STATUS.UNVERIFIED) {
      return {
        allowPersistentMemory: false,
        mode: 'ZERO_MEMORY_EPHEMERAL',
        reason: 'Unverified age defaults to Sec 9 safe zero-memory mode.'
      };
    }

    if (rec.ageStatus === AGE_STATUS.VERIFIED_MINOR_VPC) {
      if (!rec.vpcToken) {
        return {
          allowPersistentMemory: false,
          mode: 'BLOCKED_MISSING_VPC',
          reason: 'Sec 9(1) & Rule 10 require a verifiable parental consent token for under-18s.'
        };
      }
      if (!rec.rule12Exempt) {
        return {
          allowPersistentMemory: false,
          mode: 'ZERO_MEMORY_EPHEMERAL',
          reason: 'Sec 9(3) bars behavioral monitoring/persistent profiling of minors even with VPC (unless Rule 12/Schedule 4 exempt).'
        };
      }
    }

    if (!rec.allowPersonalization) {
      return {
        allowPersistentMemory: false,
        mode: 'STATELESS_CONSENT_ONLY',
        reason: 'User opted out of persistent AI memory under granular purpose selection.'
      };
    }

    return {
      allowPersistentMemory: true,
      mode: 'PARTITIONED_MEMORY_ENABLED',
      reason: `Verified Sec 5/6 consent (${rec.noticeVersion}).`
    };
  }
}
