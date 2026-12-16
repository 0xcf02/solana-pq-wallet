// Every figure of docs/WHITEPAPER.md, computed from committed artifacts
// (second review: "derive every figure from a regenerated artifact rather
// than editing it by hand"). scripts/render-whitepaper.mjs substitutes the
// `{{key}}` tokens of docs/whitepaper/WHITEPAPER.src.md with these values.
//
// A fact is a number (rendered with thousands separators) or a string. Derived
// values (ratios, sums) are computed here from their inputs, never typed.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const json = (p) => JSON.parse(readFileSync(join(root, p), 'utf8'));
const text = (p) => readFileSync(join(root, p), 'utf8');

export function facts() {
  const f = {};
  const put = (k, v) => {
    if (v === undefined || v === null || (typeof v === 'number' && !Number.isFinite(v))) throw new Error(`fact ${k} is ${v}`);
    if (k in f) throw new Error(`fact ${k} defined twice`);
    f[k] = v;
  };

  // ---------------------------------------------------------------- builds
  const b16 = json('docs/benchmarks.json');
  const b24 = json('docs/benchmarks-n24.json');
  const lmsw = json('docs/lms-wallet-benchmarks.json');
  for (const [k, b] of [['n16', b16], ['n24', b24], ['lms', lmsw]]) {
    put(`elf.${k}.sha`, b.programSha256);
    put(`elf.${k}.sha8`, b.programSha256.slice(0, 8));
    put(`elf.${k}.bytes`, b.programBytes);
  }
  put('protocol', b16.protocol);
  put('auth.n16', b16.authHeaderBytes);
  put('auth.n24', b24.authHeaderBytes);
  put('sig.n16', b16.signatureBytes);
  put('sig.n24', b24.signatureBytes);
  put('path.n16', b16.authPathBytes);
  put('path.n24', b24.authPathBytes);
  // Signature + path + randomizer (the "spend/auth size" of the comparison).
  put('authsize.n16', b16.authHeaderBytes - 12);
  put('authsize.n24', b24.authHeaderBytes - 12);
  put('samples.n16', b16.totalSamples);
  put('samples.n24', b24.totalSamples);
  put('samples.total', b16.totalSamples + b24.totalSamples);
  put('v1.cuLimit', b16.v1Config.computeUnitLimit);
  for (const [k, b] of [['b16', b16], ['b24', b24]]) {
    for (const r of b.results) {
      const key = `${k}.${r.action}.${r.format}`;
      for (const field of ['samples', 'cuMin', 'cuMean', 'cuMedian', 'cuMax', 'ixDataBytes', 'txBytes']) put(`${key}.${field}`, r[field]);
    }
  }
  for (const [k, b] of [['n16', b16], ['n24', b24]]) {
    const h = b.hookCapacity;
    put(`hooks.${k}.programMax`, h.programMax);
    put(`hooks.${k}.legacyMax`, h.legacyMax);
    put(`hooks.${k}.v1Max`, h.v1Max);
    put(`hooks.${k}.perAccount`, h.bytesPerHookAccount);
    put(`hooks.${k}.legacyAt${h.legacyMax + 1}`, h.legacyBytes[h.legacyMax + 1] ?? 0);
  }
  const t16 = b16.results.find((r) => r.action === 'transfer_sol' && r.format === 'legacy').cuMean;
  const t24 = b24.results.find((r) => r.action === 'transfer_sol' && r.format === 'v1').cuMean;
  put('derived.n24OverN16', (t24 / t16).toFixed(2));

  // ---------------------------------------------------------------- LMS build
  const lmsTransfer = lmsw.results[0];
  const lmsReplace = lmsw.results[1];
  const lmsTwo = lmsw.results[2];
  put('lmsw.transfer.cuMean', lmsTransfer.cuMean);
  put('lmsw.transfer.cuMin', lmsTransfer.cuMin);
  put('lmsw.transfer.cuMax', lmsTransfer.cuMax);
  put('lmsw.transfer.txBytes', lmsTransfer.txBytes);
  put('lmsw.transfer.sigBytes', lmsTransfer.signatureBytes);
  put('lmsw.transfer.samples', lmsTransfer.samples);
  put('lmsw.replace.cu', lmsReplace.cuMean);
  put('lmsw.replace.txBytes', lmsReplace.txBytes);
  put('lmsw.two.cuMean', lmsTwo.cuMean);
  put('lmsw.two.txBytes', lmsTwo.txBytes);
  put('lmsw.two.sigBytes', lmsTwo.signatureBytes);
  put('derived.lmsOverN16', (lmsTransfer.cuMean / t16).toFixed(2));

  const lmsb = json('docs/lms-benchmarks.json');
  lmsb.results.forEach((r, i) => {
    put(`lmsb.${i}.sigBytes`, r.signatureBytes);
    put(`lmsb.${i}.txBytes`, r.txBytes);
    if (r.samples) put(`lmsb.${i}.cuMean`, r.cuMean);
  });

  // ---------------------------------------------------------------- Squads, Vector
  const sq = json('docs/squads-benchmarks.json');
  sq.results.forEach((r, i) => {
    put(`squads.${i}.cu`, r.cu);
    put(`squads.${i}.txBytes`, r.txBytes);
  });
  const vs = json('docs/vector-squads.json');
  put('vector.commit8', vs.vectorCommit.slice(0, 7));
  vs.results.forEach((r, i) => {
    put(`vsq.${i}.cu`, r.cu);
    put(`vsq.${i}.txBytes`, r.txBytes);
  });
  const eco = json('docs/ecosystem-onchain.json');
  put('eco.readAt', eco.readAt.slice(0, 10));
  const falcon = eco.programs['Vector Falcon-512 verifier'];
  put('eco.verifierAuthority8', falcon.mainnet.upgradeAuthority.slice(0, 8));
  put('eco.squadsDevnetAuthority8', eco.programs['Squads v4'].devnet.upgradeAuthority.slice(0, 8));

  // ---------------------------------------------------------------- governance
  const reh = json('docs/assurance/upgrade-rehearsal.json');
  put('reh.from8', reh.fromElfSha256.slice(0, 8));
  put('reh.cand8', reh.candidateElfSha256.slice(0, 8));
  put('reh.fromBytes', reh.fromElfBytes);
  put('reh.capacity', reh.fromProgramDataCapacity);
  put('reh.extendNeeded', reh.extendBytesNeeded);
  put('reh.extendRequested', reh.extendBytesRequested);
  const rehStep = (re) => reh.steps.find((x) => re.test(x.step)) ?? (() => { throw new Error(`no rehearsal step ${re}`); })();
  put('reh.live.cu', rehStep(/signed under the live ELF/).cu);
  put('reh.live.txBytes', rehStep(/signed under the live ELF/).txBytes);
  put('reh.self.cu', rehStep(/signed under the candidate/).cu);
  put('reh.transfer.cu', rehStep(/TransferSol under the candidate/).cu);
  if (reh.candidateElfSha256 !== b16.programSha256) throw new Error('upgrade rehearsal was not run on the benchmarked ELF');

  // ---------------------------------------------------------------- Devnet
  const dep = json('docs/deployment.json');
  // The paper says Devnet runs the build it measures: hold it to that.
  if (dep.elfSha256 !== b16.programSha256) throw new Error(`Devnet serves ${dep.elfSha256}, not the benchmarked ${b16.programSha256}`);
  put('devnet.release', dep.release);
  put('devnet.protocol', `v${dep.protocol}`);
  put('devnet.deployedAt', dep.deployedAt.slice(0, 10));
  put('devnet.sha', dep.elfSha256);
  put('devnet.sha8', dep.elfSha256.slice(0, 8));
  put('devnet.bytes', dep.elfBytes);
  put('devnet.prevSha8', dep.previousBuild.elfSha256.slice(0, 8));
  put('devnet.extendBytes', dep.extendBytes);
  const dev = json('docs/devnet-evidence.json').evidence;
  const gov = json('docs/governance-evidence.json').evidence;
  const pqg = json('docs/pq-governance-evidence.json');
  // A rejected attack: a step named "Attack: ..." (after any label) or one that
  // states the error it expects, "(expected X)" or "(expected: X)".
  const attack = (e) => /(^|: )Attack:|\(expected[ :]/i.test(e.step);
  const sections = {};
  for (const e of dev) {
    sections[e.section] ??= { tx: 0, attacks: 0 };
    sections[e.section].tx++;
    if (attack(e)) sections[e.section].attacks++;
  }
  const s = (name) => sections[name] ?? (() => { throw new Error(`no Devnet section ${name}`); })();
  const devSummary = json('docs/devnet-evidence.json');
  if (devSummary.programId !== dep.programId || Date.parse(devSummary.ranAt) < Date.parse(dep.deployedAt)) {
    throw new Error('docs/devnet-evidence.json was not recorded against the deployed build');
  }
  put('dev.e2eDate', devSummary.ranAt.slice(0, 10));
  put('dev.v4.tx', s('Protocol v4: opt-in guardian escape').tx);
  put('dev.v4.attacks', s('Protocol v4: opt-in guardian escape').attacks);
  put('dev.core.tx', s('Core wallet').tx);
  put('dev.core.attacks', s('Core wallet').attacks);
  put('dev.v3.tx', s('Protocol v3').tx);
  put('dev.v3.attacks', s('Protocol v3').attacks);
  put('dev.hybrid.tx', s('Hybrid Ed25519 + XMSS').tx);
  put('dev.hybrid.attacks', s('Hybrid Ed25519 + XMSS').attacks);
  put('dev.relay.tx', s('Gas relayer (/api/relay)').tx);
  put('dev.relay.attacks', s('Gas relayer (/api/relay)').attacks);
  put('dev.gov.tx', gov.length);
  put('dev.gov.attacks', gov.filter(attack).length);
  put('dev.reh.tx', pqg.rehearsal.evidence.length);
  put('dev.reh.attacks', pqg.rehearsal.evidence.filter(attack).length);
  put('dev.self.tx', pqg.evidence.length);
  put('dev.self.attacks', pqg.evidence.filter(attack).length);
  // The upgrade to this build and its rehearsal (pq-governance-evidence.json).
  const up = pqg.lastUpgrade;
  if (!up || up.toElfSha256 !== dep.elfSha256 || up.fromElfSha256 !== dep.previousBuild.elfSha256) throw new Error('lastUpgrade is not the deployed transition');
  const upReh = pqg.upgradeRehearsals?.[dep.elfSha256];
  if (!upReh?.passed || upReh.fromElfSha256 !== up.fromElfSha256) throw new Error('no passing Devnet rehearsal of the deployed transition');
  const upStep = up.evidence.find((e) => /self-upgrade/.test(e.step));
  put('devup.from8', up.fromElfSha256.slice(0, 8));
  put('devup.to8', up.toElfSha256.slice(0, 8));
  put('devup.tx', up.evidence.length);
  put('devup.cu', upStep.computeUnits);
  put('devup.txBytes', upStep.txBytes);
  put('devup.extendBytes', dep.extendBytes);
  put('devup.extendNeeded', Number(/needs (\d+)/.exec(up.evidence.find((e) => /ExtendProgram/.test(e.step)).step)[1]));
  put('devup.prevBytes', dep.previousBuild.elfBytes);
  put('devup.reh.tx', upReh.evidence.length);
  put('devup.reh.attacks', upReh.evidence.filter(attack).length);
  put('devup.reh.liveCu', upReh.evidence.find((e) => /signed under the live ELF/.test(e.step)).computeUnits);
  put('devup.reh.selfCu', upReh.evidence.find((e) => /signed under the candidate/.test(e.step)).computeUnits);
  // This build: e2e + its upgrade and rehearsal. Before it (v0.4.0 build): the
  // governance demo, the hand-off of PqV5 and its first rehearsal.
  // Stage 2: the Squads multisig of PQ wallets now holds the authority.
  const st2 = pqg.stage2;
  const sqEv = json('docs/self-governance-evidence.json').evidence;
  if (!st2 || dep.upgradeAuthority !== st2.vault || dep.governance?.vault !== st2.vault) throw new Error('docs/deployment.json does not record the stage-2 authority');
  put('st2.vault8', st2.vault.slice(0, 8));
  put('st2.multisig8', st2.multisig.slice(0, 8));
  put('st2.threshold', `${st2.threshold}-of-${st2.members.length}`);
  put('st2.timeLock', st2.timeLockSeconds);
  put('st2.timeLockHours', st2.timeLockSeconds / 3600);
  put('st2.date', st2.ranAt.slice(0, 10));
  put('st2.handoff.cu', st2.evidence[0].computeUnits);
  put('st2.tx', st2.evidence.length + sqEv.length);
  put('st2.attacks', [...st2.evidence, ...sqEv].filter(attack).length);
  put('st2.twin.tx', sqEv.filter((e) => /^Twin multisig/.test(e.step)).length);
  const twinExec = sqEv.find((e) => /^Twin multisig.*executes proposal/.test(e.step));
  put('st2.twin.execCu', twinExec.computeUnits);
  // Section 12.4 says an attack counts only if the program returned the error
  // the step names: check every one, in every evidence file counted.
  const norm = (x) => x.toLowerCase().replace(/[^a-z]/g, '');
  for (const e of [...dev, ...gov, ...pqg.rehearsal.evidence, ...pqg.evidence, ...up.evidence, ...upReh.evidence, ...st2.evidence, ...sqEv]) {
    if (!e.ok) throw new Error(`Devnet evidence row not ok: ${e.step}`);
    if (!attack(e)) continue;
    const want = /\(expected:? ([\w ]+?)\)/i.exec(e.step)?.[1];
    if (!want || !e.error || !norm(e.error).startsWith(norm(want))) throw new Error(`attack row without its named error: ${e.step} -> ${e.error}`);
  }
  const curTx = dev.length + up.evidence.length + upReh.evidence.length + st2.evidence.length + sqEv.length;
  const curAttacks = dev.filter(attack).length + upReh.evidence.filter(attack).length + [...st2.evidence, ...sqEv].filter(attack).length;
  const prevTx = gov.length + pqg.rehearsal.evidence.length + pqg.evidence.length;
  const prevAttacks = gov.filter(attack).length + pqg.rehearsal.evidence.filter(attack).length + pqg.evidence.filter(attack).length;
  put('dev.cur.tx', curTx);
  put('dev.cur.attacks', curAttacks);
  put('dev.prev.tx', prevTx);
  put('dev.prev.attacks', prevAttacks);
  put('dev.total.tx', curTx + prevTx);
  put('dev.total.attacks', curAttacks + prevAttacks);

  const self = pqg.evidence.find((e) => /self-upgrade/i.test(e.step));
  put('dev.selfUpgrade.cu', self.computeUnits);
  put('dev.selfUpgrade.txBytes', self.txBytes);

  // ---------------------------------------------------------------- constants read from the code
  const constant = (file, name) => {
    const m = text(file).match(new RegExp(`${name}(?::\\s*\\w+)?\\s*=\\s*([\\d_]+)`));
    if (!m) throw new Error(`${name} not found in ${file}`);
    return Number(m[1].replace(/_/g, ''));
  };
  put('policy.horizon', constant('programs/pq-wallet/src/policy.rs', 'MAX_EXPIRY_HORIZON_SLOTS'));
  put('policy.minEscape', constant('programs/pq-wallet/src/policy.rs', 'MIN_ESCAPE_DELAY_SECS'));
  put('policy.maxEscape', constant('programs/pq-wallet/src/policy.rs', 'MAX_ESCAPE_DELAY_SECS'));
  put('policy.minEscapeDays', constant('programs/pq-wallet/src/policy.rs', 'MIN_ESCAPE_DELAY_SECS') / 86400);
  put('policy.maxEscapeDays', constant('programs/pq-wallet/src/policy.rs', 'MAX_ESCAPE_DELAY_SECS') / 86400);
  put('policy.horizonDays400', (constant('programs/pq-wallet/src/policy.rs', 'MAX_EXPIRY_HORIZON_SLOTS') * 0.4 / 86400).toFixed(0));
  put('sdk.defaultExpiry', constant('packages/sdk/src/constants.ts', 'DEFAULT_EXPIRY_SLOTS'));
  put('sdk.defaultExpirySecs', constant('packages/sdk/src/constants.ts', 'DEFAULT_EXPIRY_SLOTS') * 0.4);
  const slotMs = constant('packages/sdk/src/squads.ts', 'SQUADS_GUARDIAN_SLOT_MS');
  put('sdk.squadsSlotMs', slotMs);
  put('sdk.squadsMaxDays', (constant('programs/pq-wallet/src/policy.rs', 'MAX_EXPIRY_HORIZON_SLOTS') * slotMs / 1000 / 86400).toFixed(1));
  put('state.len', 128);
  put('loader.minExtend', constant('packages/sdk/scripts/pq-governance-devnet.ts', 'MIN_EXTEND_BYTES'));
  put('pending.len', 8 + 2 * 16);
  put('escape.len', constant('packages/sdk/src/constants.ts', 'ESCAPE_POLICY_LEN'));

  // ---------------------------------------------------------------- external inputs
  // Figures read in external sources, used to derive the SIMD-0579 projection
  // (Section 13.2). Sources: Falcon-512 verification as noted in
  // docs/REFERENCES.md (Blueshift solana-falcon512, SHAKE256 variant);
  // ML-DSA-44 one signer's Verify + Advance, Vector README at 4a6177e ("260K").
  const falconCu = 174931;
  const mldsaCu = 260000;
  put('ext.falconCu', falconCu);
  put('ext.mldsaCu', mldsaCu);
  put('derived.falconHalf', Math.round(falconCu / 2 / 1000) * 1000);
  put('derived.mldsaHalf', Math.round(mldsaCu / 2 / 1000) * 1000);
  put('derived.falconRatio', (falconCu / t16).toFixed(1));
  put('derived.falconHalfRatio', (falconCu / 2 / t16).toFixed(1));
  put('derived.mldsaRatio', (mldsaCu / t16).toFixed(1));
  put('derived.mldsaHalfRatio', (mldsaCu / 2 / t16).toFixed(1));

  // ---------------------------------------------------------------- assurance
  const forgery = json('docs/assurance/forgery-after-reuse.json');
  const pc = forgery.log2WorkPercentiles;
  put('forgery.pairs', forgery.pairs);
  put('forgery.median', pc.median.toFixed(2));
  put('forgery.p1', pc.p1.toFixed(2));
  put('forgery.p25', pc.p25.toFixed(1));
  put('forgery.p75', pc.p75.toFixed(1));
  put('forgery.p99', pc.p99.toFixed(2));
  put('forgery.mean', forgery.log2WorkMean.toFixed(2));
  const mutants = text('docs/assurance/mutants.txt');
  put('mut.program.killed', (mutants.match(/^KILLED/gm) ?? []).length);
  put('mut.program.total', (mutants.match(/^(KILLED|SURVIVED|NOT-APPLIED|BUILD-FAILED|TEST-BUILD-FAILED)/gm) ?? []).length);
  // Campaign artifacts (docs/assurance), written by the scripts named in each file.
  const tc = json('docs/assurance/test-counts.json');
  put('tests.rust', tc.rust);
  put('tests.sdk', tc.sdk);
  put('tests.web', tc.web);
  const fz = json('docs/assurance/fuzz-long.json');
  put('fuzz.parse.execs', fz.targets.parse_instruction.executions);
  put('fuzz.verify.execs', fz.targets.verify.executions);
  put('fuzz.hss.execs', fz.targets.hss_verify.executions);
  put('fuzz.hss.mins', Math.round(fz.targets.hss_verify.secondsPerWorker / 60));
  put('fuzz.workers', fz.workersPerTarget);
  put('fuzz.hours', (fz.secondsPerTarget / 3600).toFixed(1));
  put('model.cases', json('docs/assurance/model-campaign.json').cases);
  const sm = json('docs/assurance/mutants-sbf.json');
  for (const [k, pkg] of [['pqw', 'pq-wallet'], ['lms', 'pq-wallet-lms']]) {
    const r = sm[pkg];
    put(`smut.${k}.total`, r.total);
    put(`smut.${k}.killed`, r.KILLED ?? 0);
    put(`smut.${k}.survived`, r.SURVIVED ?? 0);
    put(`smut.${k}.unviable`, r.UNVIABLE ?? 0);
    put(`smut.${k}.notInElf`, r['NOT-IN-ELF'] ?? 0);
    put(`smut.${k}.tested`, (r.KILLED ?? 0) + (r.SURVIVED ?? 0) + (r.TIMEOUT ?? 0));
  }
  const cm = json('docs/assurance/mutants-crates.json');
  for (const [k, pkg] of [['pqxmss', 'pq-xmss'], ['lms', 'lms-verify']]) {
    const r = cm[pkg];
    put(`cmut.${k}.total`, r.total);
    put(`cmut.${k}.caught`, r.caught);
    put(`cmut.${k}.missed`, r.missed);
    put(`cmut.${k}.unviable`, r.unviable);
    put(`cmut.${k}.tested`, r.caught + r.missed + (r.timeout ?? 0));
  }
  return f;
}

/** Format a fact for the text: integers with thousands separators. */
export function format(v) {
  if (typeof v === 'number') return Number.isInteger(v) ? v.toLocaleString('en-US') : String(v);
  return String(v);
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('whitepaper-facts.mjs')) {
  const all = facts();
  for (const [k, v] of Object.entries(all)) console.log(`${k} = ${format(v)}`);
}
