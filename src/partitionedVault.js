/**
 * Subject- & Purpose-Partitioned Vector Vault with Non-Revival Tombstones.
 * Uses pure-JS character-trigram + word-token sparse cosine similarity
 * so the exact same code runs in Node.js tests and live in browsers.
 */

export function embedText(text) {
  const vec = new Map();
  const normalized = (text || '').toLowerCase().replace(/[^a-z0-9\s]/g, ' ');
  const words = normalized.split(/\s+/).filter((w) => w.length >= 2);

  for (const word of words) {
    vec.set(`w:${word}`, (vec.get(`w:${word}`) || 0) + 1.5);
    if (word.length >= 3) {
      for (let i = 0; i <= word.length - 3; i++) {
        const tri = `t:${word.slice(i, i + 3)}`;
        vec.set(tri, (vec.get(tri) || 0) + 0.5);
      }
    }
  }

  let normSq = 0;
  for (const v of vec.values()) {
    normSq += v * v;
  }
  const norm = Math.sqrt(normSq) || 1;
  for (const [k, v] of vec.entries()) {
    vec.set(k, v / norm);
  }
  return vec;
}

export function cosineSimilarity(vecA, vecB) {
  let dot = 0;
  const [smaller, larger] = vecA.size <= vecB.size ? [vecA, vecB] : [vecB, vecA];
  for (const [k, v] of smaller.entries()) {
    const other = larger.get(k);
    if (other !== undefined) {
      dot += v * other;
    }
  }
  return dot;
}

export class PartitionedVectorVault {
  constructor() {
    // Map<chunkId, { chunkId, subjectIds, primarySubjectId, purposeId, noticeVersion, text, embedding, createdAt }>
    this.chunks = new Map();
    // Map<namespaceKey, { disabled: boolean, disabledAt: string | null }>
    this.namespaceLocks = new Map();
    // Tombstones prevent backup restores or reindexing from resurrecting erased data
    // Map<chunkId, { purgedAt: string, reason: string, subjectIds: string[] }>
    this.tombstones = new Map();
  }

  _nsKey(subjectId, purposeId) {
    return `${subjectId}::${purposeId}`;
  }

  upsertChunk({ chunkId, subjectIds, primarySubjectId, purposeId, noticeVersion, text }) {
    if (!chunkId) {
      throw new Error('Ingestion invariant failed: chunkId is required.');
    }
    if (!Array.isArray(subjectIds) || subjectIds.length === 0) {
      throw new Error('Ingestion invariant failed: non-empty subjectIds array is mandatory (no unkeyed embeddings).');
    }
    if (!purposeId || !noticeVersion) {
      throw new Error('Ingestion invariant failed: purposeId and noticeVersion are mandatory.');
    }
    if (this.tombstones.has(chunkId)) {
      return { stored: false, blockedByTombstone: true, chunkId };
    }

    const lock = this.namespaceLocks.get(this._nsKey(primarySubjectId || subjectIds[0], purposeId));
    if (lock && lock.disabled) {
      return { stored: false, blockedByLock: true, chunkId };
    }

    const embedding = embedText(text);
    const record = {
      chunkId,
      subjectIds: Array.from(new Set(subjectIds)),
      primarySubjectId: primarySubjectId || subjectIds[0],
      purposeId,
      noticeVersion,
      text,
      embedding,
      createdAt: new Date().toISOString()
    };
    this.chunks.set(chunkId, record);
    return { stored: true, chunkId, vectorDims: embedding.size };
  }

  /**
   * Instant sub-second namespace lock for Sec 6(6) consent withdrawal.
   */
  disableNamespace(subjectId, purposeId) {
    const key = this._nsKey(subjectId, purposeId);
    const disabledAt = new Date().toISOString();
    this.namespaceLocks.set(key, { disabled: true, disabledAt });
    return { key, disabledAt };
  }

  /**
   * Queries ONLY active, non-locked chunks belonging to (subjectId, purposeId).
   */
  query({ subjectId, purposeId, queryText, topK = 3, minScore = 0.05 }) {
    const lock = this.namespaceLocks.get(this._nsKey(subjectId, purposeId));
    if (lock && lock.disabled) {
      return [];
    }

    const qVec = embedText(queryText);
    const hits = [];

    for (const chunk of this.chunks.values()) {
      if (chunk.purposeId !== purposeId) continue;
      if (!chunk.subjectIds.includes(subjectId)) continue;

      // Also block retrieval if ANY linked subject's namespace for this purpose is locked
      const anyLocked = chunk.subjectIds.some((sid) => {
        const sLock = this.namespaceLocks.get(this._nsKey(sid, purposeId));
        return sLock && sLock.disabled;
      });
      if (anyLocked) continue;

      const score = cosineSimilarity(qVec, chunk.embedding);
      if (score >= minScore) {
        hits.push({
          chunkId: chunk.chunkId,
          score: Number(score.toFixed(4)),
          text: chunk.text,
          subjectIds: chunk.subjectIds,
          purposeId: chunk.purposeId,
          noticeVersion: chunk.noticeVersion
        });
      }
    }

    hits.sort((a, b) => b.score - a.score);
    return hits.slice(0, topK);
  }

  /**
   * Cascade physical purge across all chunks referencing `subjectId` (supports multi-subject tickets).
   * Writes non-revival tombstones so backup restores cannot resurrect erased vectors.
   */
  purgeSubject(subjectId, { purposeId = null, reason = 'Sec 8(7) / Sec 12 Erasure' } = {}) {
    const purgedChunkIds = [];
    const purgedAt = new Date().toISOString();

    for (const [chunkId, chunk] of this.chunks.entries()) {
      const matchesSubject = chunk.subjectIds.includes(subjectId);
      const matchesPurpose = purposeId ? chunk.purposeId === purposeId : true;
      if (matchesSubject && matchesPurpose) {
        this.chunks.delete(chunkId);
        this.tombstones.set(chunkId, {
          purgedAt,
          reason,
          subjectIds: chunk.subjectIds
        });
        purgedChunkIds.push(chunkId);
      }
    }

    if (purposeId) {
      this.disableNamespace(subjectId, purposeId);
    }

    return { subjectId, purposeId, purgedChunkIds, purgedAt };
  }

  /**
   * Simulates restoring a snapshot/backup; tombstones block resurrection of erased chunks.
   */
  restoreFromBackup(snapshotChunks) {
    let restored = 0;
    let blockedByTombstone = 0;
    const blockedIds = [];

    for (const snap of snapshotChunks) {
      if (this.tombstones.has(snap.chunkId)) {
        blockedByTombstone++;
        blockedIds.push(snap.chunkId);
        continue;
      }
      this.chunks.set(snap.chunkId, {
        ...snap,
        embedding: snap.embedding || embedText(snap.text)
      });
      restored++;
    }

    return { restored, blockedByTombstone, blockedIds };
  }
}
