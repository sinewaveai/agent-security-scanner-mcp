import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { MCPTestClient, fixturePath } from './helpers.js';
import { scanPackages } from '../src/tools/scan-packages.js';

it('counts names as unknown in compact output when no list is loaded', async () => {
  const response = await scanPackages({ file_path: fixturePath('test-packages.py'), ecosystem: 'pypi' });
  const result = JSON.parse(response.content[0].text);
  expect(result.unknown_count).toBeGreaterThan(0);
  expect(result.unknown_count).toBe(result.total_packages_found);
  expect(result.legitimate_count).toBe(0);
  expect(result.hallucinated_count).toBe(0);
});

describe('scan_packages tool', () => {
  let client;

  beforeAll(async () => {
    client = new MCPTestClient();
    await client.start();
  }, 30000);

  afterAll(async () => {
    await client.stop();
  });

  it('should scan Python imports and detect hallucinated packages', async () => {
    const result = await client.callTool('scan_packages', {
      file_path: fixturePath('test-packages.py'),
      ecosystem: 'pypi'
    });
    expect(result.total_packages_found).toBeGreaterThan(0);
    // requests, flask, numpy, pandas should be legitimate
    expect(result.legitimate_count).toBeGreaterThan(0);
    // fake_ai_helper_pkg, nonexistent_ml_toolkit should be hallucinated
    expect(result.hallucinated_count).toBeGreaterThan(0);
    expect(result.hallucinated_packages).toBeDefined();
  });

  it('should handle non-existent file', async () => {
    const result = await client.callTool('scan_packages', {
      file_path: '/tmp/nonexistent-file-12345.py',
      ecosystem: 'pypi'
    });
    expect(result.error).toBeDefined();
  });

  it.each(['minimal', 'compact', 'full'])('reports the limits of successful lookups in %s output', async (verbosity) => {
    const result = await client.callTool('scan_packages', {
      file_path: fixturePath('express-app/app.js'),
      ecosystem: 'npm',
      verbosity
    });
    expect(result.trust_assessed).toBe(false);
    expect(result.hallucinated_count ?? result.hallucinated).toBe(0);
    const summary = result.recommendation ?? result.message;
    expect(summary).toMatch(/Bloom filter matches may be false positives/i);
    expect(summary).not.toMatch(/verified as legitimate/i);
    if (verbosity === 'full') {
      expect(result.all_results[0]).toMatchObject({
        status: 'possible_match', source: 'bloom_filter', trust_assessed: false
      });
    }
  });

  it('distinguishes files with zero package names from matches', async () => {
    const result = await client.callTool('scan_packages', {
      file_path: fixturePath('express-app/package.json'),
      ecosystem: 'npm'
    });
    expect(result.total_packages_found).toBe(0);
    expect(result.recommendation).toMatch(/no package names found/i);
  });

  it('should include unknown_count in results', async () => {
    const result = await client.callTool('scan_packages', {
      file_path: fixturePath('test-packages.py'),
      ecosystem: 'pypi',
      verbosity: 'full'
    });
    expect(result.unknown_count).toBeDefined();
  });
});
