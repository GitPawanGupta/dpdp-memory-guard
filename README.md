# DPDP-Memory-Guard

**An open-source, zero-dependency DPDP-Native AI Memory SDK & Interactive Sandbox built for India's Digital Personal Data Protection (DPDP) Act, 2023 and DPDP Rules, 2025.**

> **Origin:** Companion engineering implementation to *"The AI Memory Tax"* (IRYS Prove & Build — Challenge 01 policy & architecture teardown, audited with Irys Workbench).

---

## Why This Exists ("The AI Memory Tax")

Modern AI products build their moat on persistent memory—chat history, semantic embeddings, and fine-tuned personalization. Under India's **DPDP Act (2023)** and **DPDP Rules (2025)** (Consent Manager registration active **Nov 13, 2026**; core fiduciary duties enforcing **May 13, 2027**):
- **Fine-tuned model weights** cannot selectively erase one user's data on **Section 6(6)** withdrawal or **Section 12** erasure.
- **Unkeyed shared RAG indexes** miss third-party PII pasted inside support tickets (`customer:rohan_mehta`).
- **Under-18 users (Section 2(f) & Section 9)** are strictly barred from behavioral monitoring/tracking (**Section 9(3)**) even with Verifiable Parental Consent (**Rule 10**), unless a narrow **Rule 12 / Fourth Schedule** exception applies.
- **Blanket "zero-retention" claims** clash with **Rule 6(1)(e)** and **Rule 8(3) (Seventh Schedule)** one-year retention for security and traffic logs.

`DPDP-Memory-Guard` implements a practical **4-layer architecture** that makes AI memory **subject-partitioned, erasable, and audit-supportive**.

---

## Architecture (4 Layers)

1. **Consent & Age Gate (`src/consentGate.js`):**
   - Binds every interaction to `subjectId`, `purposeId`, and `noticeVersion` (**Sec 5 / Rule 3**).
   - Routes `unverified` and `verified_minor_vpc` users (without explicit **Rule 12** exemption) into `ZERO_MEMORY_EPHEMERAL` mode (**Sec 9(3)**).
2. **Indian PII Pre-Masking Proxy & Vault (`src/piiMasker.js`):**
   - Detects & masks **Aadhaar, PAN, Indian Mobile (+91), Email, and UPI IDs**.
   - Extracts multi-subject references (e.g., `customer:rohan_mehta`) so shared support tickets carry full subject lineage.
   - Supports per-subject reversible vault tokens (`<PII:PAN:tok_...>`) for authorized LLM inference and irreversible `[REDACTED:...]` placeholders for logs.
3. **Subject- & Purpose-Partitioned Vector Vault (`src/partitionedVault.js`):**
   - Pure-JS sparse trigram+token cosine similarity vector store.
   - Rejects any chunk missing `subjectIds`, `purposeId`, or `noticeVersion`.
   - Supports sub-millisecond namespace locking (**Sec 6(6)** cessation) and **cryptographic non-revival tombstones** so cold backup restores cannot resurrect erased vectors.
4. **Lifecycle Engine & 1-Year Log Quarantine (`src/lifecycleEngine.js`):**
   - Separates `REQUEST_RECEIVED` -> `PROCESSING_STOPPED` -> `ERASURE_VERIFIED` -> `LEGALLY_RETAINED_LOGS`.
   - Quarantines mandatory 365-day security/processing logs (**Rule 6(1)(e) / Rule 8(3)**) completely isolated from AI retrieval and training, plus tracks **Rule 14** grievances (90-day ceiling).

---

## Quick Start

### 1. Run Automated Tests (Node.js 20+, Zero Dependencies)
```bash
npm test
```

### 2. Run CLI Lifecycle Walkthrough
```bash
npm run demo
```

### 3. Launch Live Interactive Web Workbench Locally
```bash
npx serve .
# or with Python:
python -m http.server 8080
```
Open `http://localhost:8080` (works directly on **GitHub Pages**, **Vercel**, or **Netlify** with zero build step).

---

## SDK Usage

```js
import { DPDPMemoryGuard, AGE_STATUS } from './src/index.js';

const guard = new DPDPMemoryGuard();

guard.registerConsent({
  subjectId: 'user_ananya',
  purposeId: 'fintech_support',
  noticeVersion: 'dpdp_notice_2027_v1',
  ageStatus: AGE_STATUS.VERIFIED_ADULT
});

const ingested = guard.ingestInteraction({
  subjectId: 'user_ananya',
  purposeId: 'fintech_support',
  promptText: 'My PAN ABCDE1234F failed for customer:rohan_mehta via ananya@okicici.'
});

// Sec 6(6) Instant Namespace Lock
guard.withdrawConsent({ subjectId: 'user_ananya', purposeId: 'fintech_support' });

// Sec 12 Cascade Purge + Tombstones + 1-Yr Log Quarantine
const receipt = guard.executeErasure({ subjectId: 'rohan_mehta' });
```

---

## Project Structure
```text
dpdp-memory-guard/
├── index.html                        # Live Interactive Web Workbench
├── styles.css                        # Responsive dark UI styling
├── app.js                            # Browser controller wired to src/
├── package.json                      # ESM config & test/demo scripts
├── LICENSE                           # MIT License
├── src/
│   ├── index.js                      # Public SDK exports
│   ├── piiMasker.js                  # Indian PII detection, vault tokens & multi-subject tags
│   ├── consentGate.js                # Sec 5/6/9 & Rule 10/12 policy engine
│   ├── partitionedVault.js           # Cosine RAG + namespace locks + non-revival tombstones
│   └── lifecycleEngine.js            # Withdrawal, cascade purge & 1-yr log quarantine
├── tests/
│   └── dpdpGuard.test.js             # Node built-in test suite (5 passing tests)
└── examples/
    └── demo.js                       # End-to-end CLI demo
```

---

## License
MIT License — see [LICENSE](./LICENSE).
