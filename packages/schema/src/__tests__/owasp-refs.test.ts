import { describe, expect, it } from 'vitest';
import { CRXO_RULES_CATALOG } from '../index';

// Every OWASP reference the catalog cites, written exactly as rules-catalog.ts writes it, with the
// OWASP page it was read from on 2026-12-10. The SARIF rule tags and the /cli page show these
// strings. A reference not on this list fails the test: read it on OWASP's page, then add it here.
const OWASP_REFS = new Map<string, string>([
  // OWASP Top 10 for Agentic Applications 2026. Each page's title reads "ASI0n: <title>".
  ['ASI02 Tool Misuse and Exploitation', 'https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/'],
  ['ASI03 Identity and Privilege Abuse', 'https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/'],
  ['ASI04 Agentic Supply Chain Vulnerabilities', 'https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/'],
  ['ASI05 Unexpected Code Execution (RCE)', 'https://genai.owasp.org/agentic-applications-2026/asi05-unexpected-code-execution-rce/'],
  ['ASI06 Memory & Context Poisoning', 'https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/'],
  ['ASI10 Rogue Agents', 'https://genai.owasp.org/agentic-applications-2026/asi10-rogue-agents/'],
  // OWASP Top 10 for LLM Applications 2026. Each page's title reads "LLM0n:2026 <title>".
  ['LLM02:2026 Sensitive Information Disclosure', 'https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/'],
  ['LLM10:2026 Improper Output Handling', 'https://genai.owasp.org/llm2026/llm102026-improper-output-handling/'],
  // OWASP Agentic Skills Top 10 (Incubator): AST01 is "Malicious Skills". The catalog cites the ID only.
  ['OWASP AST01', 'https://owasp.org/www-project-agentic-skills-top-10/ast01'],
]);

// Not OWASP: NIST AI RMF references the same field carries. Pinned so a change shows; this test
// does not check them against NIST.
const OTHER_REFS = new Set(['NIST AI RMF MANAGE 4.1', 'NIST MANAGE 2.4']);

// The owaspAgenticRef of every rule in rules-catalog.ts, and undefined for a rule that has none.
// A Map, so toEqual counts the rules with none too: a reference changed, added or deleted on any
// rule fails the test, and so does a rule added to or removed from the catalog.
const REF_BY_RULE = new Map<string, string | undefined>([
  ['CRXO-001', undefined],
  ['CRXO-002', undefined],
  ['CRXO-003', undefined],
  ['CRXO-004', undefined],
  ['CRXO-005', undefined],
  ['CRXO-006', 'ASI04 Agentic Supply Chain Vulnerabilities'],
  ['CRXO-007', 'ASI04 Agentic Supply Chain Vulnerabilities'],
  ['CRXO-008', 'ASI05 Unexpected Code Execution (RCE)'],
  ['CRXO-009', 'ASI03 Identity and Privilege Abuse'],
  ['CRXO-010', 'LLM02:2026 Sensitive Information Disclosure'],
  ['CRXO-011', undefined],
  ['CRXO-012', undefined],
  ['CRXO-013', undefined],
  ['CRXO-014', undefined],
  ['CRXO-015', undefined],
  ['CRXO-016', undefined],
  ['CRXO-017', undefined],
  ['CRXO-018', undefined],
  ['CRXO-019', undefined],
  ['CRXO-020', undefined],
  ['CRXO-021', 'LLM10:2026 Improper Output Handling'],
  ['CRXO-022', 'ASI02 Tool Misuse and Exploitation / ASI04 Agentic Supply Chain Vulnerabilities'],
  ['CRXO-023', 'ASI03 Identity and Privilege Abuse'],
  ['CRXO-024', 'NIST AI RMF MANAGE 4.1'],
  ['CRXO-025', 'ASI10 Rogue Agents / NIST MANAGE 2.4'],
  ['CRXO-026', 'OWASP AST01 / ASI06 Memory & Context Poisoning'],
]);

const refParts = () =>
  CRXO_RULES_CATALOG.flatMap((rule) =>
    (rule.owaspAgenticRef ? rule.owaspAgenticRef.split(' / ') : []).map((part) => ({ ruleId: rule.ruleId, part })),
  );

describe('OWASP references in the rules catalog', () => {
  it('maps every rule in the catalog to its reference, or to none', () => {
    expect(new Map(CRXO_RULES_CATALOG.map((rule) => [rule.ruleId, rule.owaspAgenticRef]))).toEqual(REF_BY_RULE);
  });

  it('cites only OWASP identifiers and titles on the allowlist', () => {
    const unknown = refParts()
      .filter(({ part }) => !OWASP_REFS.has(part) && !OTHER_REFS.has(part))
      .map(({ ruleId, part }) => `${ruleId}: ${part}`);
    expect(unknown).toEqual([]);
  });

  it('keeps no allowlist entry the catalog does not cite', () => {
    const cited = new Set(refParts().map(({ part }) => part));
    expect([...OWASP_REFS.keys(), ...OTHER_REFS].filter((ref) => !cited.has(ref))).toEqual([]);
  });

  it('names the OWASP page of each identifier on the allowlist', () => {
    for (const [ref, url] of OWASP_REFS) {
      const id = ref.match(/^(?:OWASP )?(ASI\d{2}|LLM\d{2}:2026|AST\d{2})(?: |$)/)?.[1];
      expect(id, ref).toBeDefined();
      expect(url.toLowerCase(), ref).toContain(id!.replace(':', '').toLowerCase());
    }
  });
});
