/**
 * Further reading — the papers this lab teaches from, by exhibit.
 *
 * The data has the same shape as Hidden Bit's shared `ReadingData`
 * (crypto-lab-hidden-bit/experiments, release 2026.12.10.1), and the markup uses the
 * same list structure and class names, so the lab can switch to the shared renderer
 * without changing this data. It is rendered here rather than imported because this
 * lab has no Challenge workspace and does not otherwise depend on Hidden Bit.
 *
 * The section is static HTML in index.html and a list in README.md, both generated
 * from this file. `src/reading.test.ts` fails if either drifts; run
 * `UPDATE_READING=1 npx vitest run src/reading.test.ts` to rewrite them.
 *
 * Every citation was checked against Crossref on 17 Dec 2026 (title, authors, venue,
 * volume, pages, year). `library` is the paper's ID in the Master Catalog.
 */

export interface ReadingPaper {
  readonly doi?: string;
  readonly url?: string;
  readonly cite: string;
  readonly short: string;
  readonly library: string;
  readonly checkedUtc: string;
}

export interface ReadingData {
  readonly papers: Readonly<Record<string, ReadingPaper>>;
  readonly exhibits: Readonly<Record<string, readonly { readonly paper: string; readonly why: string }[]>>;
  readonly labels: Readonly<Record<string, string>>;
}

const CHECKED = '2026-12-17T00:00:00Z';

export const READING_DATA = {
  papers: {
    musig: {
      doi: '10.1007/s10623-019-00608-x',
      cite: 'Gregory Maxwell, Andrew Poelstra, Yannick Seurin and Pieter Wuille, “Simple Schnorr Multi-Signatures with Applications to Bitcoin,” Designs, Codes and Cryptography 87(9), 2019, pp. 2139–2164',
      short: 'Maxwell, Poelstra, Seurin and Wuille (Designs, Codes and Cryptography 2019)',
      library: 'CL563',
      checkedUtc: CHECKED,
    },
    musig2: {
      doi: '10.1007/978-3-030-84242-0_8',
      cite: 'Jonas Nick, Tim Ruffing and Yannick Seurin, “MuSig2: Simple Two-Round Schnorr Multi-signatures,” Advances in Cryptology — CRYPTO 2021, 2021, pp. 189–221',
      short: 'Nick, Ruffing and Seurin (CRYPTO 2021)',
      library: 'CL265',
      checkedUtc: CHECKED,
    },
    drijvers: {
      doi: '10.1109/sp.2019.00050',
      cite: 'Manu Drijvers, Kasra Edalatnejad, Bryan Ford, Eike Kiltz, Julian Loss, Gregory Neven and Igors Stepanovs, “On the Security of Two-Round Multi-Signatures,” 2019 IEEE Symposium on Security and Privacy, 2019, pp. 1084–1101',
      short: 'Drijvers et al. (IEEE S&P 2019)',
      library: 'EP2018-0417',
      checkedUtc: CHECKED,
    },
    wagner: {
      doi: '10.1007/3-540-45708-9_19',
      cite: 'David Wagner, “A Generalized Birthday Problem,” Advances in Cryptology — CRYPTO 2002, 2002, pp. 288–304',
      short: 'Wagner (CRYPTO 2002)',
      library: 'CL16180',
      checkedUtc: CHECKED,
    },
    ros: {
      doi: '10.1007/s00145-022-09436-0',
      cite: 'Fabrice Benhamouda, Tancrède Lepoint, Julian Loss, Michele Orrù and Mariana Raykova, “On the (in)Security of ROS,” Journal of Cryptology 35(4), 2022, article 25',
      short: 'Benhamouda, Lepoint, Loss, Orrù and Raykova (Journal of Cryptology 2022)',
      library: 'EP2020-0945',
      checkedUtc: CHECKED,
    },
  },
  exhibits: {
    session: [
      {
        paper: 'musig2',
        why: 'The two-round protocol this exhibit steps through: the first round (nonces) can run before the message is known, and the partial signatures sum to one ordinary Schnorr signature. BIP-327 fixes the exact hash tags, encodings and tweaking rules the lab implements.',
      },
    ],
    keyagg: [
      {
        paper: 'musig',
        why: 'Where the key-aggregation coefficients come from: each key is weighted by a hash of the whole key list and that key, and the aggregate key is the weighted sum. BIP-327’s KeyAgg keeps this rule.',
      },
    ],
    rogue: [
      {
        paper: 'musig',
        why: 'Why naive aggregation (adding the keys) falls to a rogue-key attack, and the plain public-key model, in which signers never have to prove they know their secret keys.',
      },
    ],
    nonce: [
      {
        paper: 'musig',
        why: 'The published scheme signs in three rounds. The note on its ePrint page (2018/068) explains that the two-round version first proposed was replaced after a flaw was found in its security proof.',
      },
      {
        paper: 'drijvers',
        why: 'Finds flaws in the security proofs of the two-round, pairing-free schemes BCJ, MWLD and two-round MuSig, and gives sub-exponential attacks on them and on CoSi when sessions run concurrently. The four-session forgery here follows its generalised-birthday route.',
      },
      {
        paper: 'wagner',
        why: 'The k-tree algorithm the four-session forgery runs. With four lists it finds an n-bit sum in roughly 2^(n/3) work, which is why the lab narrows the challenge so the search finishes in a browser tab.',
      },
      {
        paper: 'ros',
        why: 'Solves the ROS problem in polynomial time once more than log p sessions run concurrently, breaking two-round MuSig, CoSi and blind Schnorr signatures, among others. The 256-session forgery here is this attack at the full 256-bit width.',
      },
      {
        paper: 'musig2',
        why: 'The fix: each signer sends several nonces, combined with a coefficient computed from all of them. The main theorem is stated for four nonces in the random oracle model; the two-nonce version BIP-327 uses is proven with the algebraic group model added.',
      },
    ],
  },
  labels: {
    session: 'Signing Session',
    keyagg: 'Key Aggregation',
    rogue: 'Rogue Key Attack',
    nonce: 'Why Two Nonces',
  },
} as const satisfies ReadingData;

const escape = (value: string): string =>
  value.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

const href = (paper: ReadingPaper): string => (paper.doi ? `https://doi.org/${paper.doi}` : paper.url!);

/** One entry per paper, in the papers' declared order, with every exhibit that cites it. */
export function readingEntries(data: ReadingData): { paper: ReadingPaper; exhibits: string[]; notes: string[] }[] {
  const ids = Object.keys(data.exhibits);
  return Object.keys(data.papers).flatMap((key) => {
    const exhibits = ids.filter((id) => data.exhibits[id]?.some((entry) => entry.paper === key));
    if (!exhibits.length) return [];
    return [
      {
        paper: data.papers[key]!,
        exhibits: exhibits.map((id) => data.labels[id] ?? id),
        notes: exhibits.flatMap((id) =>
          data.exhibits[id]!.filter((entry) => entry.paper === key).map((entry) => `${data.labels[id] ?? id}: ${entry.why}`),
        ),
      },
    ];
  });
}

/** The inside of `<section id="further-reading">`, one list item per line. */
export function renderReadingSection(data: ReadingData = READING_DATA): string {
  const items = readingEntries(data).map(
    ({ paper, exhibits, notes }) =>
      `<li data-paper-id="${escape(paper.library)}"><span class="reading-refs">${escape(exhibits.join(', '))}</span> ${escape(paper.cite)}. <a href="${escape(href(paper))}">${paper.doi ? `doi:${escape(paper.doi)}` : 'Official source (no DOI)'}</a><p class="reading-why">${escape(notes.join(' '))}</p></li>`,
  );
  return [
    '<h2 id="further-reading-title">Further reading</h2>',
    '<p>The papers behind the exhibits above. Each note says which exhibit draws on the paper and what to look for in it.</p>',
    '<ul class="reading-list">',
    ...items,
    '</ul>',
  ].join('\n');
}

/** The README list, generated from the same data. */
export function readingMarkdown(data: ReadingData = READING_DATA): string {
  return (
    readingEntries(data)
      .map(
        ({ paper, exhibits, notes }) =>
          `- **${exhibits.join(', ')}.** ${paper.cite}. [${paper.doi ? `doi:${paper.doi}` : 'Official source (no DOI)'}](${href(paper)}) — ${notes.join(' ')} (Catalog ${paper.library}; Crossref checked ${paper.checkedUtc.slice(0, 10)}.)`,
      )
      .join('\n') + '\n'
  );
}
