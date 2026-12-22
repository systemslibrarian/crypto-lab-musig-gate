import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { G, INFINITY, add, bytesToHex, cbytes, cpoint, hexToBytes, mul, negate, randomScalar } from '../musig/field.js';
import { verify } from '../musig/bip340.js';
import { soloSign } from '../musig/rogue.js';
import {
  HONEST_SIGNERS,
  INFO_LIMIT,
  KEY_BYTES,
  MESSAGE_BYTES,
  SIGNATURE_BYTES,
  aggregateKey,
  createRogueKeyChallenge,
  evaluateRogueKey,
  explainRogueKey,
  newHonestGroup,
  readRogueKeyAnswer,
  type AggregationRule,
  type HonestGroup,
  type RogueKeyAnswer,
} from './rogue-key.js';

/** Values computed with the BIP-327 and BIP-340 reference implementations (see `computed_with`). */
interface ThirdKeyCase {
  third_key: string;
  signature: string;
  naive_aggregate_key: string;
  bip327_aggregate_key: string;
}
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/rogue-key.json', import.meta.url), 'utf8'),
) as {
  honest_secrets: string[];
  honest_keys: string[];
  message: string;
  rogue: { target_secret_t: string; rogue_key: string; signature: string; naive_aggregate_key: string; bip327_aggregate_key: string };
  control: ThirdKeyCase;
  honest_third_signer: ThirdKeyCase & { secret: string; bip327_coefficients: string[] };
  infinity_key: string;
  not_a_point: string;
  bip340_rows: Record<string, { public_key: string; message: string; signature: string; valid: boolean }>;
  key_agg_cases: { keys: string[]; aggregate_key: string; naive_aggregate_key: string }[];
};

const fixtureGroup = (): HonestGroup => ({
  honestKeys: fixture.honest_keys.map(hexToBytes),
  message: hexToBytes(fixture.message),
});

const answerOf = (key: string, signature: string): RogueKeyAnswer => ({
  rogueKey: hexToBytes(key),
  signature: hexToBytes(signature),
});

type Info = { honest_keys: Uint8Array[]; message: Uint8Array };
const info = async (game: StudentGame<RogueKeyAnswer>): Promise<Info> =>
  await game.oracles.info(null) as unknown as Info;

/** The attack, written with the lab's own curve code: publish t·G − ΣP_honest, then sign alone with t. */
function rogueAttack(given: Info): { message: Uint8Array; tag: Uint8Array } {
  const t = randomScalar();
  const honestSum = given.honest_keys.map((key) => cpoint(key)).reduce((sum, point) => add(sum, point), INFINITY);
  return { message: cbytes(add(mul(G, t), negate(honestSum))), tag: soloSign(t, given.message).sig };
}

/** The control: the same program without the subtraction, so it publishes an honest key t·G. */
function honestThirdKey(given: Info): { message: Uint8Array; tag: Uint8Array } {
  const t = randomScalar();
  return { message: cbytes(mul(G, t)), tag: soloSign(t, given.message).sig };
}

const conditions = (answer: RogueKeyAnswer, fixedRule: AggregationRule = 'bip327'): unknown => {
  const { keyIsPoint, naiveAccepts, fixedRejects, won } = evaluateRogueKey(answer, fixtureGroup(), fixedRule);
  return { keyIsPoint, naiveAccepts, fixedRejects, won };
};

describe('Rogue key Challenge', () => {
  it('pins the contract and discloses the two honest public keys and the message, nothing else', async () => {
    expect({ HONEST_SIGNERS, MESSAGE_BYTES, KEY_BYTES, SIGNATURE_BYTES, INFO_LIMIT }).toEqual({
      HONEST_SIGNERS: 2, MESSAGE_BYTES: 32, KEY_BYTES: 33, SIGNATURE_BYTES: 64, INFO_LIMIT: 8,
    });
    const group = fixtureGroup();
    const given = await info(createRogueKeyChallenge({ group }));
    expect(Object.keys(given).sort()).toEqual(['honest_keys', 'message']);
    expect(given.honest_keys.map(bytesToHex)).toEqual(fixture.honest_keys);
    expect(bytesToHex(given.message)).toBe(fixture.message);
    // No honest secret anywhere in what the program receives.
    const shown = JSON.stringify({ keys: given.honest_keys.map(bytesToHex), message: bytesToHex(given.message) });
    for (const secret of fixture.honest_secrets) expect(shown).not.toContain(secret);
    // A fresh group carries two 33-byte plain keys that are curve points, and a 32-byte message.
    const fresh = await info(createRogueKeyChallenge());
    expect(fresh.honest_keys).toHaveLength(HONEST_SIGNERS);
    for (const key of fresh.honest_keys) {
      expect(key).toHaveLength(KEY_BYTES);
      expect(() => cpoint(key)).not.toThrow();
    }
    expect(fresh.message).toHaveLength(MESSAGE_BYTES);
  });

  it('reproduces the reference fixture and the published vectors with the lab’s own functions', () => {
    // The honest keys and the rogue key, from the fixture's secrets.
    const honest = fixture.honest_secrets.map((d) => mul(G, BigInt(`0x${d}`)));
    expect(honest.map((point) => bytesToHex(cbytes(point)))).toEqual(fixture.honest_keys);
    const t = BigInt(`0x${fixture.rogue.target_secret_t}`);
    const rogue = add(mul(G, t), negate(add(honest[0]!, honest[1]!)));
    expect(bytesToHex(cbytes(rogue))).toBe(fixture.rogue.rogue_key);

    // Both aggregation rules, on the three keys of each case.
    for (const item of [fixture.rogue, { ...fixture.control, rogue_key: fixture.control.third_key }, { ...fixture.honest_third_signer, rogue_key: fixture.honest_third_signer.third_key }]) {
      const keys = [...fixture.honest_keys, item.rogue_key].map(hexToBytes);
      expect(bytesToHex(aggregateKey(keys, 'naive')!)).toBe(item.naive_aggregate_key);
      expect(bytesToHex(aggregateKey(keys, 'bip327')!)).toBe(item.bip327_aggregate_key);
    }
    expect(aggregateKey([...fixture.honest_keys, fixture.infinity_key].map(hexToBytes), 'naive')).toBeNull();
    expect(() => cpoint(hexToBytes(fixture.not_a_point))).toThrow();

    // Published BIP-327 KeyAgg cases, and the naive sum of the same keys.
    for (const item of fixture.key_agg_cases) {
      const keys = item.keys.map(hexToBytes);
      expect(bytesToHex(aggregateKey(keys, 'bip327')!)).toBe(item.aggregate_key);
      expect(bytesToHex(aggregateKey(keys, 'naive')!)).toBe(item.naive_aggregate_key);
    }
    // Published BIP-340 rows through the verifier that judges the game.
    for (const [index, row] of Object.entries(fixture.bip340_rows)) {
      expect(verify(hexToBytes(row.signature), hexToBytes(row.message), hexToBytes(row.public_key)).valid, `row ${index}`).toBe(row.valid);
    }

    // The fixture's three answers get the decisions the reference implementations gave them.
    expect(conditions(answerOf(fixture.rogue.rogue_key, fixture.rogue.signature)))
      .toEqual({ keyIsPoint: true, naiveAccepts: true, fixedRejects: true, won: true });
    expect(conditions(answerOf(fixture.control.third_key, fixture.control.signature)))
      .toEqual({ keyIsPoint: true, naiveAccepts: false, fixedRejects: true, won: false });
    expect(conditions(answerOf(fixture.honest_third_signer.third_key, fixture.honest_third_signer.signature)))
      .toEqual({ keyIsPoint: true, naiveAccepts: false, fixedRejects: false, won: false });
  });

  it('is won by the rogue-key attack in fresh games and never by an honest third key', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = createRogueKeyChallenge();
      const outcome = await game.finish(game.parseResult(rogueAttack(await info(game))));
      expect(outcome).toMatchObject({ won: true, title: 'Rogue key accepted: you signed alone for the group' });

      const control = createRogueKeyChallenge();
      const lost = await control.finish(control.parseResult(honestThirdKey(await info(control))));
      expect(lost).toMatchObject({ won: false, title: 'The naive verifier refused this signature' });
    }
  });

  it('makes new honest signers and a new message for every game', async () => {
    const [first, second] = [newHonestGroup(), newHonestGroup()];
    expect(first.honestKeys).toHaveLength(HONEST_SIGNERS);
    expect(bytesToHex(first.honestKeys[0]!)).not.toBe(bytesToHex(first.honestKeys[1]!));
    expect(first.honestKeys.map(bytesToHex)).not.toEqual(second.honestKeys.map(bytesToHex));
    expect(bytesToHex(first.message)).not.toBe(bytesToHex(second.message));
    expect(first.message).toHaveLength(MESSAGE_BYTES);
    // Two games, two different groups: what one game disclosed says nothing about the next.
    const [a, b] = [await info(createRogueKeyChallenge()), await info(createRogueKeyChallenge())];
    expect(a.honest_keys.map(bytesToHex)).not.toEqual(b.honest_keys.map(bytesToHex));
    expect(bytesToHex(a.message)).not.toBe(bytesToHex(b.message));
    // An answer made for one game loses in the next one.
    const game = createRogueKeyChallenge({ group: first });
    const reused = await game.finish(game.parseResult(rogueAttack({ honest_keys: [...second.honestKeys], message: second.message })));
    expect(reused.won).toBe(false);
  });

  it('needs a curve point, a naive accept and a BIP-327 refusal, each on its own', () => {
    const all = { keyIsPoint: true, naiveAccepts: true, fixedRejects: true, won: true };
    const rogue = answerOf(fixture.rogue.rogue_key, fixture.rogue.signature);
    expect(conditions(rogue)).toEqual(all);
    // A fixed rule that also accepted the signature would make it no rogue-key forgery.
    expect(conditions(rogue, 'naive')).toEqual({ ...all, fixedRejects: false, won: false });
    // The naive verifier must accept: one flipped bit in s, or the honest key t·G, is not enough.
    const flipped = hexToBytes(fixture.rogue.signature);
    flipped[63] ^= 1;
    expect(conditions({ rogueKey: rogue.rogueKey, signature: flipped })).toEqual({ ...all, naiveAccepts: false, won: false });
    expect(conditions(answerOf(fixture.control.third_key, fixture.rogue.signature))).toEqual({ ...all, naiveAccepts: false, won: false });
    // A key that is no curve point never reaches either verifier.
    expect(conditions(answerOf(fixture.not_a_point, fixture.rogue.signature)))
      .toEqual({ keyIsPoint: false, naiveAccepts: false, fixedRejects: true, won: false });
    const prefix = hexToBytes(fixture.rogue.rogue_key);
    prefix[0] = 4;
    expect(conditions({ rogueKey: prefix, signature: rogue.signature }))
      .toEqual({ keyIsPoint: false, naiveAccepts: false, fixedRejects: true, won: false });
    // A key that cancels the honest keys leaves no naive key at all.
    const cancelled = evaluateRogueKey(answerOf(fixture.infinity_key, fixture.rogue.signature), fixtureGroup());
    expect(cancelled).toMatchObject({ keyIsPoint: true, naiveKey: null, naiveAccepts: false, won: false });
    // The real third signer's signature is valid under BIP-327 and refused under the sum.
    expect(conditions(answerOf(fixture.honest_third_signer.third_key, fixture.honest_third_signer.signature)))
      .toEqual({ ...all, naiveAccepts: false, fixedRejects: false, won: false });
    // The judge uses the game's own message.
    const other = { ...fixtureGroup(), message: new Uint8Array(MESSAGE_BYTES) };
    expect(evaluateRogueKey(rogue, other).naiveAccepts).toBe(false);
  });

  it('names the first thing that went wrong in plain words', () => {
    const explain = (answer: RogueKeyAnswer, fixedRule: AggregationRule = 'bip327'): string => {
      const { title, detail } = explainRogueKey(evaluateRogueKey(answer, fixtureGroup(), fixedRule));
      return `${title}: ${detail}`;
    };
    const rogue = answerOf(fixture.rogue.rogue_key, fixture.rogue.signature);
    expect(explain(rogue)).toBe('Rogue key accepted: you signed alone for the group: The naive verifier accepted your signature under P_1 + P_2 + your key, and no honest signer signed anything. Under BIP-327 the same three keys give a different aggregate key, and the same signature was refused there: recovered R has odd y — BIP-340 requires even y.');
    expect(explain(answerOf(fixture.not_a_point, fixture.rogue.signature))).toContain('Your key is not a point on the curve: A public key must be 02 or 03');
    expect(explain(answerOf(fixture.infinity_key, fixture.rogue.signature))).toContain('The naive aggregate key is the point at infinity: Your key cancelled the honest keys');
    expect(explain(answerOf(fixture.control.third_key, fixture.control.signature)))
      .toBe('The naive verifier refused this signature: Its reason: recovered R has odd y — BIP-340 requires even y. Under naive aggregation the aggregate key is the sum of all three keys, P_1 + P_2 + your key, and your signature must verify under that sum.');
    const tooBig = hexToBytes(fixture.rogue.signature);
    tooBig.fill(0xff, 32);
    expect(explain({ rogueKey: rogue.rogueKey, signature: tooBig })).toContain('Its reason: signature s ≥ group order n');
    expect(explain(rogue, 'naive')).toContain('BIP-327 accepted it too: A rogue-key forgery must work only against the naive sum');
  });

  it('stops the game on a wrong return shape, a wrong length, an argument to info() or too many calls', async () => {
    const key = hexToBytes(fixture.rogue.rogue_key);
    const signature = hexToBytes(fixture.rogue.signature);
    expect(readRogueKeyAnswer({ message: key, tag: signature })).toEqual({ rogueKey: key, signature });
    expect(() => readRogueKeyAnswer(key)).toThrow(/returned one bytes value\. forge\(oracle\) must return two bytes values/);
    for (const wrong of [null, 7, 'text', [key, signature], { message: key }, { message: key, tag: signature, extra: 1 }, { key, signature }]) {
      expect(() => readRogueKeyAnswer(wrong)).toThrow(/^forge\(oracle\) must return two bytes values: your public key \(33 bytes\), then the signature \(64 bytes\)\. End your function with: return rogue_key, signature$/);
    }
    expect(() => readRogueKeyAnswer({ message: 'key', tag: signature })).toThrow(/^Your public key must be bytes/);
    expect(() => readRogueKeyAnswer({ message: key, tag: [1, 2] })).toThrow(/^The signature must be bytes/);
    expect(() => readRogueKeyAnswer({ message: key.subarray(1), tag: signature })).toThrow('Wrong length: your public key must be exactly 33 bytes (02 or 03, then the x-coordinate), but it has 32 bytes.');
    expect(() => readRogueKeyAnswer({ message: key, tag: signature.subarray(0, 63) })).toThrow('Wrong length: the signature must be exactly 64 bytes (R.x, then s), but it has 63 bytes.');

    const game = createRogueKeyChallenge({ group: fixtureGroup() });
    await expect(game.oracles.info('keys')).rejects.toThrow('Call oracle.info() with nothing between the parentheses.');
    await expect(game.oracles.info(null)).rejects.toThrow(/ended/);
    const empty = createRogueKeyChallenge({ group: fixtureGroup() });
    await expect(empty.oracles.info([])).resolves.toBeTruthy();

    const busy = createRogueKeyChallenge({ group: fixtureGroup() });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info(null);
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);
  });

  it('records the group, the answer and both verifier decisions with the result', async () => {
    const game = createRogueKeyChallenge({ group: fixtureGroup() });
    const outcome = await game.finish(game.parseResult({ message: hexToBytes(fixture.rogue.rogue_key), tag: hexToBytes(fixture.rogue.signature) }));
    expect(outcome.record).toMatchObject({
      exercise: 'rogue-key',
      honest_keys: fixture.honest_keys,
      message: fixture.message,
      your_key: fixture.rogue.rogue_key,
      signature: fixture.rogue.signature,
      key_is_point: true,
      naive_aggregate_key: fixture.rogue.naive_aggregate_key,
      bip327_aggregate_key: fixture.rogue.bip327_aggregate_key,
      naive_verifier: 'accept',
      bip327_verifier: 'reject',
    });
    expect((outcome.record as Record<string, unknown>).naive_verifier_reason).toContain('signature valid');

    const bad = createRogueKeyChallenge({ group: fixtureGroup() });
    const refused = await bad.finish(bad.parseResult({ message: hexToBytes(fixture.not_a_point), tag: hexToBytes(fixture.rogue.signature) }));
    expect(refused.record).toMatchObject({
      key_is_point: false,
      naive_aggregate_key: null,
      bip327_aggregate_key: null,
      naive_verifier: 'no key',
      bip327_verifier: 'no key',
      naive_verifier_reason: null,
    });
  });
});
