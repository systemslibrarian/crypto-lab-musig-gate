/**
 * Challenge game: publish a rogue key last and sign alone for a group that adds its keys.
 *
 * Every game makes two new honest signers and a new 32-byte message. The honest signers'
 * secret keys are thrown away as soon as their public keys exist, and nobody signs anything:
 * the student receives the two public keys and the message, and returns a third public key and
 * one BIP-340 signature. The answer is judged by the lab's own code: `cpoint` reads the key,
 * `naiveKeyAgg` and BIP-327 `keyAgg` aggregate the three keys, and the lab's BIP-340 `verify`
 * checks the signature under each aggregate key. Nothing here re-implements those rules.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { G, bytesToHex, cbytes, cpoint, mul, randomBytes, randomScalar, xbytes } from '../musig/field.js';
import { verify, type VerifyResult } from '../musig/bip340.js';
import { keyAgg } from '../musig/keyagg.js';
import { naiveKeyAgg } from '../musig/naive.js';

/** Two honest signers publish first; the student's key is the third and last. */
export const HONEST_SIGNERS = 2;
/** The message is 32 bytes, like the SHA-256 digest the Rogue Key exhibit signs. */
export const MESSAGE_BYTES = 32;
/** A BIP-327 plain public key: 0x02 or 0x03, then the 32-byte x-coordinate. */
export const KEY_BYTES = 33;
/** A BIP-340 signature: R.x, then s. */
export const SIGNATURE_BYTES = 64;
/** `oracle.info()` is free and returns the same values every time within one game. */
export const INFO_LIMIT = 8;

/** The two ways to turn a list of public keys into one aggregate key. */
export type AggregationRule = 'naive' | 'bip327';

/** One game's public values. The honest signers' secret keys are not kept. */
export interface HonestGroup {
  readonly honestKeys: readonly Uint8Array[];
  readonly message: Uint8Array;
}

export interface RogueKeyAnswer {
  readonly rogueKey: Uint8Array;
  readonly signature: Uint8Array;
}

export interface RogueKeyEvaluation {
  /** The returned key decodes to a point on secp256k1. */
  readonly keyIsPoint: boolean;
  /** x-only naive aggregate key, or null when the key is not a point or the sum is infinity. */
  readonly naiveKey: Uint8Array | null;
  /** x-only aggregate key under the fixed rule, or null when it cannot be formed. */
  readonly fixedKey: Uint8Array | null;
  /** The lab's BIP-340 verifier accepted the signature under the naive aggregate key. */
  readonly naiveAccepts: boolean;
  /** The lab's BIP-340 verifier refused the same signature under the BIP-327 aggregate key. */
  readonly fixedRejects: boolean;
  readonly won: boolean;
  readonly naive: VerifyResult | null;
  readonly fixed: VerifyResult | null;
}

/** Two new honest signers and a new message. Their secret keys end with this function. */
export function newHonestGroup(): HonestGroup {
  const honestKeys = Array.from({ length: HONEST_SIGNERS }, () => cbytes(mul(G, randomScalar())));
  return { honestKeys, message: randomBytes(MESSAGE_BYTES) };
}

/** The x-only aggregate key of `keys` under one rule, or null when that rule cannot form one. */
export function aggregateKey(keys: readonly Uint8Array[], rule: AggregationRule): Uint8Array | null {
  try {
    return xbytes(rule === 'naive' ? naiveKeyAgg([...keys]) : keyAgg([...keys]).Q);
  } catch {
    return null;
  }
}

/**
 * Judge one answer and state each win condition separately.
 *
 * The key list is the honest keys, then the student's key: the attacker publishes last, as in
 * the Rogue Key exhibit. `fixedRule` is BIP-327 in every real game; tests set it to 'naive' to
 * reach the case in which the fixed rule accepts the signature too.
 */
export function evaluateRogueKey(
  answer: RogueKeyAnswer,
  group: HonestGroup,
  fixedRule: AggregationRule = 'bip327',
): RogueKeyEvaluation {
  let keyIsPoint = true;
  try {
    cpoint(answer.rogueKey);
  } catch {
    keyIsPoint = false;
  }
  const keys = [...group.honestKeys, answer.rogueKey];
  const naiveKey = keyIsPoint ? aggregateKey(keys, 'naive') : null;
  const fixedKey = keyIsPoint ? aggregateKey(keys, fixedRule) : null;
  const naive = naiveKey ? verify(answer.signature, group.message, naiveKey) : null;
  const fixed = fixedKey ? verify(answer.signature, group.message, fixedKey) : null;
  const naiveAccepts = naive !== null && naive.valid;
  const fixedRejects = fixed === null || !fixed.valid;
  return {
    keyIsPoint,
    naiveKey,
    fixedKey,
    naiveAccepts,
    fixedRejects,
    won: naiveAccepts && fixedRejects,
    naive,
    fixed,
  };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainRogueKey(result: RogueKeyEvaluation): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Rogue key accepted: you signed alone for the group',
      detail: `The naive verifier accepted your signature under P_1 + P_2 + your key, and no honest signer signed anything. Under BIP-327 the same three keys give a different aggregate key, and the same signature was refused there: ${result.fixed?.reason ?? 'no aggregate key'}.`,
    };
  }
  if (!result.keyIsPoint) {
    return {
      title: 'Your key is not a point on the curve',
      detail: 'A public key must be 02 or 03 followed by the x-coordinate of a point on secp256k1. The lab reads every key before it adds anything, so this key never reached the verifier.',
    };
  }
  if (result.naiveKey === null) {
    return {
      title: 'The naive aggregate key is the point at infinity',
      detail: 'Your key cancelled the honest keys completely. The sum is the zero of the group, which is not a public key, so nothing can be signed under it. Aim at a key whose secret you know instead.',
    };
  }
  if (!result.naiveAccepts) {
    return {
      title: 'The naive verifier refused this signature',
      detail: `Its reason: ${result.naive?.reason ?? 'no aggregate key'}. Under naive aggregation the aggregate key is the sum of all three keys, P_1 + P_2 + your key, and your signature must verify under that sum.`,
    };
  }
  return {
    title: 'BIP-327 accepted it too',
    detail: 'A rogue-key forgery must work only against the naive sum. Under BIP-327 the same three keys must give a key whose secret nobody knows, so the same signature must be refused there.',
  };
}

const SHAPE = `forge(oracle) must return two bytes values: your public key (${KEY_BYTES} bytes), then the signature (${SIGNATURE_BYTES} bytes). End your function with: return rogue_key, signature`;

/**
 * Read the answer strictly. Every refusal here ends the game as an error, never as a loss.
 *
 * The shared runner turns a Python tuple (bytes, bytes) into { message, tag }; a dict with exactly
 * those two keys arrives the same way. A tuple with other items never gets here: the runner stops it.
 */
export function readRogueKeyAnswer(raw: unknown): RogueKeyAnswer {
  if (raw instanceof Uint8Array) throw new Error(`forge(oracle) returned one bytes value. ${SHAPE}`);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(SHAPE);
  const keys = Reflect.ownKeys(raw);
  const prototype: unknown = Object.getPrototypeOf(raw);
  if ((prototype !== Object.prototype && prototype !== null) || keys.length !== 2 || !keys.includes('message') || !keys.includes('tag')) {
    throw new Error(SHAPE);
  }
  const { message: rogueKey, tag: signature } = raw as { message: unknown; tag: unknown };
  if (!(rogueKey instanceof Uint8Array)) throw new Error(`Your public key must be bytes. ${SHAPE}`);
  if (!(signature instanceof Uint8Array)) throw new Error(`The signature must be bytes. ${SHAPE}`);
  if (rogueKey.length !== KEY_BYTES) {
    throw new Error(`Wrong length: your public key must be exactly ${KEY_BYTES} bytes (02 or 03, then the x-coordinate), but it has ${rogueKey.length} bytes.`);
  }
  if (signature.length !== SIGNATURE_BYTES) {
    throw new Error(`Wrong length: the signature must be exactly ${SIGNATURE_BYTES} bytes (R.x, then s), but it has ${signature.length} bytes.`);
  }
  return { rogueKey, signature };
}

/** What `oracle.info()` discloses: the honest public keys and the message, nothing else. */
export function publicValues(group: HonestGroup): WireValue {
  return { honest_keys: group.honestKeys.map((key) => key.slice()), message: group.message.slice() };
}

export interface RogueKeyOptions {
  /** A fixed group for tests. Real games always make a new one. */
  readonly group?: HonestGroup;
}

/** One fresh game for the browser Challenge. */
export function createRogueKeyChallenge(options: RogueKeyOptions = {}): StudentGame<RogueKeyAnswer> {
  const group = options.group ?? newHonestGroup();
  return createBudgetedGame<RogueKeyAnswer>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return publicValues(group);
        },
      },
    },
    parseResult: readRogueKeyAnswer,
    judge(answer: RogueKeyAnswer): KitJudgement {
      const result = evaluateRogueKey(answer, group);
      const decision = (check: VerifyResult | null): string => (check === null ? 'no key' : check.valid ? 'accept' : 'reject');
      return {
        won: result.won,
        ...explainRogueKey(result),
        record: {
          exercise: 'rogue-key',
          honest_keys: group.honestKeys.map(bytesToHex),
          message: bytesToHex(group.message),
          your_key: bytesToHex(answer.rogueKey),
          signature: bytesToHex(answer.signature),
          key_is_point: result.keyIsPoint,
          naive_aggregate_key: result.naiveKey ? bytesToHex(result.naiveKey) : null,
          bip327_aggregate_key: result.fixedKey ? bytesToHex(result.fixedKey) : null,
          naive_verifier: decision(result.naive),
          naive_verifier_reason: result.naive?.reason ?? null,
          bip327_verifier: decision(result.fixed),
          bip327_verifier_reason: result.fixed?.reason ?? null,
        },
      };
    },
  });
}
