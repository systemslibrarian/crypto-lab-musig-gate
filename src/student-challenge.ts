import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import rogueKeySolution from '../python/solutions/rogue_key.py?raw';
import rogueKeyStarter from '../python/starters/rogue_key.py?raw';
import {
  HONEST_SIGNERS,
  INFO_LIMIT,
  KEY_BYTES,
  MESSAGE_BYTES,
  SIGNATURE_BYTES,
  createRogueKeyChallenge,
  type RogueKeyAnswer,
} from './challenge/rogue-key.js';

/** The number of honest signers as a word, for the sentences below. */
const SIGNERS = ['no', 'one', 'two', 'three', 'four'][HONEST_SIGNERS] ?? String(HONEST_SIGNERS);

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return { message: new Uint8Array(33), tag: new Uint8Array(64) }; }';

const FORGERY_SUCCESS = 'Forgery success is the share of fresh games you won. A game counts as won when this lab’s BIP-340 verifier accepts your signature under the naive aggregate key, the plain sum of the two honest keys and yours, and refuses the same signature under the BIP-327 aggregate key of the same three keys. The result is about this lab’s naive aggregation rule. It says nothing about real MuSig2 software, which uses BIP-327.';

const API_HINT = `def forge(oracle) -> tuple[bytes, bytes]. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "honest_keys", a list of the ${SIGNERS} honest public keys (${KEY_BYTES} bytes each), and "message", the ${MESSAGE_BYTES} bytes to sign. End with return rogue_key, signature.`;

/** The shared quick reference says that forge returns m, t. Here it returns a public key and a signature. */
const QUICK_REFERENCE = `Return shape in this lab: <code>forge</code> returns your public key (${KEY_BYTES} bytes) and your signature (${SIGNATURE_BYTES} bytes) as two bytes values: <code>return rogue_key, signature</code>. The runner calls this pair <code>(message, tag)</code> in its error messages.`;

const READING = [
  {
    href: 'https://doi.org/10.1007/s10623-019-00608-x',
    label: 'Maxwell, Poelstra, Seurin and Wuille (2019), Simple Schnorr Multi-Signatures with Applications to Bitcoin: the rogue-key attack and the key-aggregation coefficients',
  },
  {
    href: 'https://doi.org/10.1007/978-3-030-84242-0_8',
    label: 'Nick, Ruffing and Seurin (2021), MuSig2: the scheme that BIP-327 makes into a standard',
  },
];

export const rogueKey: StudentExercise<RogueKeyAnswer> = {
  id: 'musig-rogue-key',
  label: 'Publish a rogue key and sign alone for the group',
  description:
    'Two honest signers have published their public keys. The aggregate key is the plain sum of their keys and yours, and the honest signers will not sign anything.',
  inputHint:
    `Return two bytes values: your public key (${KEY_BYTES} bytes: 02 or 03, then the x-coordinate) and a ${SIGNATURE_BYTES}-byte BIP-340 signature on the message. The starter’s encode() and bip340_sign() make both.`,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction:
      'Real secp256k1 public keys and real BIP-340 signatures, checked by this lab’s own verifier. The naive rule makes the aggregate key as Q = P_1 + P_2 + P_3, with no coefficients. BIP-327 makes it as Q = a_1·P_1 + a_2·P_2 + a_3·P_3. A coefficient a_i is a number that multiplies a key. Here a_1 and a_3 are hashes of the whole key list and of that key, and BIP-327 gives the second key the coefficient a_2 = 1.',
    game:
      `You receive the ${SIGNERS} honest public keys and a ${MESSAGE_BYTES}-byte message. You publish the third key, last, and return one signature on the message. The honest signers never sign, so your signature is the only one. The starter already has the curve arithmetic and an ordinary one-person BIP-340 signer.`,
    budget: `Calling oracle.info() is free, up to ${INFO_LIMIT} times per game. You get one answer per game.`,
    predict:
      'Before you run anything, decide how often a signer who publishes last can sign alone under the naive rule: never, sometimes or always. Then decide the same for BIP-327.',
    notes: [
      'The key list is the honest keys first, then yours. A public key is a point d·G on the curve, where G is a fixed point called the generator and the whole number d is the secret key.',
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: rogueKeyStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: rogueKeySolution,
    title: 'Subtract the honest keys, then sign alone',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The program picks a secret t and publishes t·G − (P_1 + P_2). The naive rule adds that key to P_1 + P_2, so the honest keys cancel and the aggregate key is exactly t·G. The program knows t, so it signs alone with an ordinary BIP-340 signature, and the verifier accepts it. The published key is an ordinary point, so no check of the key format can catch it. BIP-327 multiplies P_1 and the attacker’s key by coefficients that are hashes of the whole key list, and that list includes the key the attacker is still choosing (P_2 gets the coefficient 1). The honest keys no longer cancel, and the same signature is refused.',
  },
  createGame: () => createRogueKeyChallenge(),
};

export function mountMusigGateChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [rogueKey],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Publish your public key last, then sign alone for a group that adds its members’ keys.',
    intro:
      'The Rogue Key Attack tab runs this attack for you. Here you write it yourself in Python and measure how often it works. Two honest signers publish their public keys first, and you publish yours last. The naive rule only adds the keys, so the last key can undo the others. BIP-327 first multiplies the first key and yours by numbers made from a hash of the whole key list, and your answer must fail there.',
    rules:
      `Every game makes ${SIGNERS} new honest signers and a new ${MESSAGE_BYTES}-byte message. The honest signers never sign anything. You win a game when your key is a point on the curve, this lab’s BIP-340 verifier accepts your signature under the naive aggregate key P_1 + P_2 + your key, and the same verifier refuses the same signature under the BIP-327 aggregate key of the same three keys. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with new honest signers and a new message. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what oracle.info() gave your program and the verdict on your answer: the first rule it broke, or, in a won game, what the verifier decided under each aggregate key. Each game throws the honest signers’ secret keys away as soon as their public keys exist, so they are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you think a signer who publishes last can sign alone, under the naive rule and under BIP-327.',
        'Run the starter without changing it. It publishes an honest key of its own. Explain why its signature does not verify under the naive aggregate key.',
        'Write the attack and compare your measured success with your prediction.',
        'Read the last completed game after a run that wins. Explain why the same signature is refused under the BIP-327 aggregate key.',
        'Name the value that BIP-327 hashes into the coefficients a_1 and a_3, so that the last signer can no longer cancel the others.',
      ],
      handIn: 'Hand in your program, the exported results and one sentence that answers the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'musig-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'musig-gate-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if ((item.textContent ?? '').startsWith('Return shapes:')) item.innerHTML = QUICK_REFERENCE;
      }
    },
  });
}
