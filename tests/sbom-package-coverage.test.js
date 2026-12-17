import { expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';
import { collectEvidence } from '../src/lib/compliance-evidence.js';
import { sbomCheckHallucinations } from '../src/tools/sbom-hallucinations.js';

// Exercise only offline name lookup, without loading a package snapshot.
vi.mock('../src/tools/scan-project.js', () => ({
  scanProject: async () => ({ content: [{ text: '{"error":"disabled for this test"}' }] }),
}));
vi.mock('../src/lib/osv-client.js', () => ({ queryBatch: async () => new Map() }));

it('reports missing data separately from unsupported ecosystems in both reports', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'sbom-coverage-'));
  try {
    const sbomPath = join(directory, 'bom.json');
    writeFileSync(sbomPath, JSON.stringify({ components: [
      { name: 'example', purl: 'pkg:npm/example@1.0.0' },
      { name: 'other', purl: 'pkg:golang/other@1.0.0' },
    ] }));
    const result = await sbomCheckHallucinations({ sbom_path: sbomPath });
    const output = JSON.parse(result.content[0].text);
    expect(output).toMatchObject({
      legitimate_count: 0, hallucinated_count: 0, unsupported_count: 2, trust_assessed: false,
      unsupported_packages: [
        { status: 'unknown', source: null, reason: 'No package list loaded for npm' },
        { status: 'unsupported_ecosystem', reason: expect.stringContaining('not available') },
      ],
    });
    const bundle = await collectEvidence({ directory, sbomPath });
    expect(bundle.scan).toBeNull();
    expect(bundle.tools_run).not.toContain('scan_project');
    expect(bundle.supply_chain.hallucinations).toEqual(output);
  } finally {
    rmSync(directory, { recursive: true });
  }
});
