/**
 * Offerings and list prices from docs/BUSINESS_PLAN.md (section 3.2, v1.0,
 * December 14, 2026). Paymaster and swap-fee numbers are not repeated here:
 * the page reads them from the SDK (`@0xcf02/solana-pq/paymaster` and
 * `/swap-fee`), the same tables the relayer meters with.
 */
export interface PlanColumn {
  name: string;
  price: string;
  sub?: string;
  highlight?: boolean;
}

export interface Offering {
  id: 'A' | 'B' | 'C' | 'D';
  name: string;
  segment: string;
  job: string;
  columns: PlanColumn[];
  rows: { label: string; values: string[] }[];
  footnote?: string;
}

export const OFFERINGS: Offering[] = [
  {
    id: 'A',
    name: 'PQ Authority & Treasury Guard',
    segment: 'B2B: protocols, DAOs, funds, validators',
    job: 'Move upgrade, mint, treasury and DAO-executor authorities behind a hash-based PQ signature, hybrid with the multisig you already run.',
    columns: [
      { name: 'Free', price: '$0', sub: 'Devnet / Testnet + self-hosted Apache core' },
      { name: 'Pro', price: '$299/mo', sub: '$2,990/year' },
      { name: 'Business', price: '$1,499/mo', sub: '$14,990/year', highlight: true },
      { name: 'Enterprise', price: 'From $4,000/mo', sub: 'typical $48k-150k/year' },
    ],
    rows: [
      { label: 'Network', values: ['Devnet / Testnet', 'Mainnet', 'Mainnet', 'Mainnet, dedicated relayer'] },
      { label: 'Protected authorities', values: ['1 (Devnet)', '3', '15', 'Unlimited'] },
      { label: 'Treasury vaults', values: ['1 (Devnet)', '1', '5', 'Unlimited'] },
      { label: 'Hybrid guardian (Squads vault*, HSM key)', values: ['Yes', 'Yes', 'Yes', 'Yes'] },
      { label: 'Upgrade console, authority monitoring', values: ['Console only', 'Yes', 'Yes + Slack / PagerDuty', 'Yes + custom integrations'] },
      { label: 'Sponsored PQ actions / month', values: ['100 (Devnet)', '500', '5,000', 'Custom'] },
      { label: 'Timelocks, M-of-N PQ, policy engine (Phase 4)', values: ['-', '-', 'On release', 'On release'] },
      { label: 'Audit-log export, attestation letters', values: ['-', '-', 'Yes', 'Yes'] },
      { label: 'HSM key ceremony', values: ['-', '-', 'Remote, 1/year', 'On-site, unlimited'] },
      { label: 'Self-hosted relay / governance license (BSL)', values: ['-', '-', '-', 'Yes'] },
      { label: 'Support / SLA', values: ['Community', 'Email, 2 business days', 'Shared Slack, 99.9%, 4h P1', '24/7, 99.95%, 1h P1'] },
    ],
    footnote:
      '* An Ed25519 / HSM guardian is demonstrated on Devnet. A Squads v4 vault PDA as guardian is supported by the CPI design and queued for Devnet integration testing.',
  },
  {
    id: 'B',
    name: 'PQ WaaS & Paymaster API',
    segment: 'B2B2C: wallets, consumer apps, games',
    job: 'Give end users PQ wallets with no Ed25519 fee-payer key: the paymaster signs only as fee payer, after a policy check and simulation.',
    columns: [], // filled from PAYMASTER_TIERS on the page
    rows: [],
    footnote:
      'A PQ action is one PQ-authorized instruction (TransferSol, TransferToken, Execute, RotateRoot, SetGuardian) relayed by the paymaster. Root rotations are metered at $0.',
  },
  {
    id: 'C',
    name: 'PQ Cold Vault Extension & Mobile',
    segment: 'B2C: prosumers and long-term holders',
    job: 'A quantum-safe vault address for long-term holdings, with a hardware Ed25519 key as hybrid guardian.',
    columns: [
      { name: 'Free', price: '$0' },
      { name: 'Vault Plus', price: '$9.99/mo', sub: 'or $99/year', highlight: true },
      { name: 'Vault Private', price: '$1,999/year', sub: 'holders above $250k' },
    ],
    rows: [
      { label: 'PQ wallet, extension + mobile, hardware hybrid', values: ['Yes', 'Yes', 'Yes'] },
      { label: 'Gas', values: ['Own fee payer, or 20 sponsored actions/month', '200 sponsored actions/month', 'Unlimited (fair use)'] },
      { label: 'Encrypted leaf-state sync across devices', values: ['-', 'Yes', 'Yes'] },
      { label: 'Concierge setup, key-hygiene review, inheritance plan', values: ['-', '-', 'Yes'] },
    ],
  },
  {
    id: 'D',
    name: '2027 Quantum Readiness Audit & Migration',
    segment: 'Enterprise services',
    job: 'Know which keys are exposed, decide what to migrate, and execute the migration safely before the March 31, 2027 registry deadline.',
    columns: [
      { name: 'PQ Exposure Report', price: 'Free', sub: 'instant' },
      { name: 'Readiness Assessment', price: '$15,000', sub: 'up to 5 programs, +$2,000 each extra', highlight: true },
      { name: 'Migration Package', price: '$40,000-90,000', sub: 'scope-based, median $60,000' },
      { name: 'Readiness Retainer', price: '$5,000/mo', sub: '3-month minimum' },
    ],
    rows: [
      { label: 'Duration', values: ['Instant', '2 weeks', '3-6 weeks', 'Through end of 2027'] },
      {
        label: 'Deliverable',
        values: [
          'Authority classification, exposure score',
          'Authority inventory, key provenance, per-key decision, board memo',
          'Rehearsal, ceremony, hybrid hand-off, verification, attestation, 3 months of Guard Business',
          'On-call, registry bridge, scheme upgrades',
        ],
      },
      { label: 'Payment', values: ['-', '50% upfront, 50% on delivery', '40% / 40% / 20% milestones', 'Monthly in advance'] },
    ],
    footnote: 'The Assessment fee is credited 100% against a Migration Package signed within 60 days.',
  },
];

export const STATUS_DISCLOSURE =
  'Solana PQ Wallet is experimental and live on Devnet only. It is not audited by a third-party firm: security assurance comes from structured Solana Audit Skill reviews with findings and fixes tracked publicly, hybrid co-signing with your existing Squads or HSM key, a minimal reproducible Apache-2.0 core and 36 live Devnet transactions. Mainnet plans start after the Phase 2 work (further review rounds, formal verification of the leaf bitmask, mainnet canary); a third-party firm audit is optional and client-funded or grant-sponsored. Prices are list prices from the business plan and may change before mainnet availability. Devnet use, including the public paymaster, is free.';
