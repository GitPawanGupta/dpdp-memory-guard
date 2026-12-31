import { DPDPMemoryGuard, AGE_STATUS } from './src/index.js';

let guard = new DPDPMemoryGuard();
let latestSnapshot = null;

const PRESETS = {
  fintech: {
    subjectId: 'user_ananya',
    purposeId: 'fintech_support',
    noticeVersion: 'dpdp_notice_2027_v1',
    ageStatus: AGE_STATUS.VERIFIED_ADULT,
    rule12Exempt: false,
    promptText:
      'Hi, my Aadhaar 2345 6789 0123 and PAN ABCDE1234F failed eKYC while transferring to customer:rohan_mehta via ananya@okicici (phone +91 9876543210).'
  },
  minor: {
    subjectId: 'minor_kabir',
    purposeId: 'edtech_tutor',
    noticeVersion: 'dpdp_notice_2027_v1',
    ageStatus: AGE_STATUS.VERIFIED_MINOR_VPC,
    rule12Exempt: false,
    promptText:
      'Help me solve quadratic equations before my exam tomorrow. You can message me at kabir.study@gmail.com or 9811223344.'
  },
  health: {
    subjectId: 'user_vikram',
    purposeId: 'care_assistant',
    noticeVersion: 'dpdp_notice_2027_v2',
    ageStatus: AGE_STATUS.VERIFIED_ADULT,
    rule12Exempt: false,
    promptText:
      'Follow-up prescription query for vikram.rao@example.org (mobile 9822334455): Metformin dosage timing after breakfast.'
  }
};

const el = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function refreshInspectors() {
  el('kpi-chunks').textContent = guard.vectorVault.chunks.size;
  let activeKeys = 0;
  for (const v of guard.piiVault.subjectVaults.values()) {
    if (v.active) activeKeys++;
  }
  el('kpi-keys').textContent = activeKeys;
  el('kpi-locks').textContent = guard.vectorVault.namespaceLocks.size;
  el('kpi-tombstones').textContent = guard.vectorVault.tombstones.size;
  el('kpi-logs').textContent = guard.quarantinedSecurityLogs.length;

  const chunksDiv = el('chunks-table');
  if (guard.vectorVault.chunks.size === 0) {
    chunksDiv.innerHTML = '<div class="placeholder">No active vector chunks stored.</div>';
  } else {
    chunksDiv.innerHTML = Array.from(guard.vectorVault.chunks.values())
      .map(
        (c) => `
      <div class="record-item">
        <div><strong>${escapeHtml(c.chunkId)}</strong> · Purpose: <code>${escapeHtml(c.purposeId)}</code> · Notice: <code>${escapeHtml(c.noticeVersion)}</code></div>
        <div style="margin:4px 0;">Subjects: ${c.subjectIds.map((s) => `<code>${escapeHtml(s)}</code>`).join(' ')}</div>
        <div style="color:#94a3b8;">Stored Vector Text (Masked): ${escapeHtml(c.text)}</div>
      </div>`
      )
      .join('');
  }

  const logsDiv = el('logs-table');
  if (guard.quarantinedSecurityLogs.length === 0) {
    logsDiv.innerHTML = '<div class="placeholder">No compliance logs recorded yet.</div>';
  } else {
    logsDiv.innerHTML = [...guard.quarantinedSecurityLogs]
      .reverse()
      .map(
        (l) => `
      <div class="record-item">
        <div><span class="pill pill-blue">${escapeHtml(l.eventType)}</span> <strong>${escapeHtml(l.logId)}</strong> · Subject: <code>${escapeHtml(l.subjectId)}</code></div>
        <div style="margin-top:3px; color:#94a3b8;">Retain Until: ${escapeHtml(l.retainUntil.slice(0, 10))} (${escapeHtml(l.ruleBasis)})</div>
        <div style="margin-top:3px;"><code>${escapeHtml(JSON.stringify(l.details))}</code></div>
      </div>`
      )
      .join('');
  }
}

function handleIngest() {
  const subjectId = el('in-subject').value.trim();
  const purposeId = el('in-purpose').value.trim();
  const noticeVersion = el('in-notice').value.trim();
  const ageStatus = el('in-age').value;
  const rule12Exempt = el('in-rule12').checked;
  const promptText = el('in-prompt').value;

  guard.registerConsent({
    subjectId,
    purposeId,
    noticeVersion,
    ageStatus,
    vpcToken: ageStatus === AGE_STATUS.VERIFIED_MINOR_VPC ? 'digilocker_vpc_token_demo' : null,
    rule12Exempt
  });

  const out = guard.ingestInteraction({ subjectId, purposeId, promptText });
  el('q-subject').value = subjectId;
  el('q-purpose').value = purposeId;
  el('lc-subject').value = subjectId;
  el('lc-purpose').value = purposeId;

  const badgeClass = out.storedInMemory ? 'pill-green' : 'pill-amber';
  el('ingest-output').innerHTML = `
    <div class="kv"><span class="pill ${badgeClass}">${escapeHtml(out.policy.mode)}</span> Stored in Vector Vault: <strong>${out.storedInMemory}</strong></div>
    <div class="kv"><strong>Reason:</strong> ${escapeHtml(out.policy.reason)}</div>
    <div class="kv"><strong>Detected PII (${out.piiFindings.length}):</strong> ${out.piiFindings.map((f) => `<code>${escapeHtml(f.type)}</code>`).join(' ') || 'None'}</div>
    <div class="kv"><strong>Multi-Subject Lineage:</strong> ${out.subjectIdsDetected.map((s) => `<code>${escapeHtml(s)}</code>`).join(' ')}</div>
    <div class="kv"><strong>Masked Prompt Sent to LLM:</strong><br/><code>${escapeHtml(out.maskedPromptForLLM)}</code></div>
    <div class="kv"><strong>Quarantined Log ID:</strong> <code>${escapeHtml(out.securityLogId)}</code></div>
  `;
  refreshInspectors();
}

function handleQuery() {
  const subjectId = el('q-subject').value.trim();
  const purposeId = el('q-purpose').value.trim();
  const queryText = el('q-text').value;
  const res = guard.retrieveContext({ subjectId, purposeId, queryText });

  if (!res.allowed) {
    el('query-output').innerHTML = `<div class="kv"><span class="pill pill-red">BLOCKED · ${escapeHtml(res.mode)}</span></div><div>${escapeHtml(res.reason)}</div>`;
    return;
  }

  if (res.hits.length === 0) {
    el('query-output').innerHTML = '<div class="placeholder">0 matching chunks found (or namespace locked / purged).</div>';
    return;
  }

  el('query-output').innerHTML = res.hits
    .map(
      (h) => `
    <div class="record-item">
      <div><strong>${escapeHtml(h.chunkId)}</strong> · Cosine Score: <span class="pill pill-green">${h.score}</span></div>
      <div style="margin-top:4px;">Detokenized Context: ${escapeHtml(h.detokenizedText)}</div>
    </div>`
    )
    .join('');
}

document.querySelectorAll('.chip[data-preset]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const p = PRESETS[btn.dataset.preset];
    el('in-subject').value = p.subjectId;
    el('in-purpose').value = p.purposeId;
    el('in-notice').value = p.noticeVersion;
    el('in-age').value = p.ageStatus;
    el('in-rule12').checked = p.rule12Exempt;
    el('in-prompt').value = p.promptText;
  });
});

el('btn-ingest').addEventListener('click', handleIngest);
el('btn-query').addEventListener('click', handleQuery);

el('btn-snapshot').addEventListener('click', () => {
  latestSnapshot = guard.createSnapshot();
  el('lifecycle-output').innerHTML = `<div class="kv"><span class="pill pill-blue">SNAPSHOT CAPTURED</span> Saved <strong>${latestSnapshot.length}</strong> vector chunk(s) to simulated cold backup.</div>`;
});

el('btn-withdraw').addEventListener('click', () => {
  const subjectId = el('lc-subject').value.trim();
  const purposeId = el('lc-purpose').value.trim() || 'fintech_support';
  const res = guard.withdrawConsent({ subjectId, purposeId });
  el('lifecycle-output').innerHTML = `
    <div class="kv"><span class="pill pill-amber">${escapeHtml(res.state)}</span> Sec 6(6) Access Disabled in <strong>${res.accessDisableMs} ms</strong></div>
    <div class="kv">Namespace Locked: <code>${escapeHtml(res.namespaceLock.key)}</code></div>
  `;
  refreshInspectors();
});

el('btn-erase').addEventListener('click', () => {
  const subjectId = el('lc-subject').value.trim();
  const purposeId = el('lc-purpose').value.trim() || null;
  const receipt = guard.executeErasure({ subjectId, purposeId });
  el('lifecycle-output').innerHTML = `
    <div class="kv"><span class="pill pill-green">ERASURE VERIFIED · ${escapeHtml(receipt.receiptId)}</span></div>
    <div class="kv"><strong>Lifecycle States:</strong> ${receipt.states.map((s) => `<code>${escapeHtml(s)}</code>`).join(' → ')}</div>
    <div class="kv"><strong>Purged Vectors:</strong> ${receipt.purgedVectorChunks.length} · <strong>Vault Key Destroyed:</strong> ${receipt.vaultKeyDestroyed} (${receipt.destroyedTokensCount} tokens)</div>
    <div class="kv"><strong>Tombstones Written:</strong> ${receipt.tombstonesWritten} · <strong>Quarantined 1-Yr Logs Retained:</strong> ${receipt.quarantinedStatutoryLogsCount}</div>
  `;
  refreshInspectors();
});

el('btn-restore').addEventListener('click', () => {
  if (!latestSnapshot) {
    el('lifecycle-output').innerHTML = '<div class="placeholder">Take a Backup Snapshot first (Step 1) before erasing and restoring!</div>';
    return;
  }
  const res = guard.restoreSnapshot(latestSnapshot);
  el('lifecycle-output').innerHTML = `
    <div class="kv"><span class="pill pill-green">NON-REVIVAL VERIFIED</span> Restored: <strong>${res.restored}</strong> · Blocked by Tombstone: <strong>${res.blockedByTombstone}</strong></div>
    <div class="kv">Blocked Chunk IDs: ${res.blockedIds.map((id) => `<code>${escapeHtml(id)}</code>`).join(' ') || 'None'}</div>
  `;
  refreshInspectors();
});

el('btn-load-demo').addEventListener('click', () => {
  guard = new DPDPMemoryGuard();
  latestSnapshot = null;
  Object.values(PRESETS).forEach((p) => {
    guard.registerConsent({
      subjectId: p.subjectId,
      purposeId: p.purposeId,
      noticeVersion: p.noticeVersion,
      ageStatus: p.ageStatus,
      vpcToken: p.ageStatus === AGE_STATUS.VERIFIED_MINOR_VPC ? 'digilocker_vpc_demo' : null,
      rule12Exempt: p.rule12Exempt
    });
    guard.ingestInteraction({
      subjectId: p.subjectId,
      purposeId: p.purposeId,
      promptText: p.promptText
    });
  });
  el('ingest-output').innerHTML = '<div class="kv"><span class="pill pill-green">DEMO LOADED</span> Loaded Fintech (Adult), EdTech (Under-18 Zero-Memory), and Health AI scenarios. Notice EdTech minor was NOT stored in Vector Vault!</div>';
  refreshInspectors();
});

el('btn-reset').addEventListener('click', () => {
  guard = new DPDPMemoryGuard();
  latestSnapshot = null;
  el('ingest-output').innerHTML = '<div class="placeholder">Sandbox reset.</div>';
  el('query-output').innerHTML = '<div class="placeholder">Run a query to verify partitioned isolation &amp; detokenization.</div>';
  el('lifecycle-output').innerHTML = '<div class="placeholder">Test withdrawal, purge, and backup non-revival.</div>';
  refreshInspectors();
});

refreshInspectors();
