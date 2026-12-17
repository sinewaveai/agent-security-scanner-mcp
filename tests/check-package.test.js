import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { MCPTestClient } from './helpers.js';
import { checkPackage } from '../src/tools/check-package.js';

// Package lists are loaded in the MCP subprocess only.
it('reports missing local data without classifying the package', async () => {
  const response = await checkPackage({ package_name: 'express', ecosystem: 'npm' });
  const result = JSON.parse(response.content[0].text);
  expect(result).toMatchObject({ status: 'unknown', source: null, trust_assessed: false });
  expect(result.legitimate).toBeUndefined();
  expect(result.hallucinated).toBeUndefined();
});

describe('check_package tool', () => {
  let client;

  beforeAll(async () => {
    client = new MCPTestClient();
    await client.start();
  }, 30000);

  afterAll(async () => {
    await client.stop();
  });

  // Bloom filter ecosystems (pypi, rubygems)
  it('reports a Bloom filter hit as a possible name match only', async () => {
    const result = await client.callTool('check_package', {
      package_name: 'requests',
      ecosystem: 'pypi'
    });
    expect(result.legitimate).toBe(true);
    expect(result.hallucinated).toBe(false);
    expect(result.bloom_filter).toBe(true);
    expect(result).toMatchObject({ status: 'possible_match', source: 'bloom_filter', trust_assessed: false });
    expect(result.recommendation).toMatch(/possible match/i);
    expect(result.recommendation).not.toMatch(/safe to use|exists in registry/i);
  });

  it('should detect fake-pkg-xyz as hallucinated pypi package', async () => {
    const result = await client.callTool('check_package', {
      package_name: 'fake-ai-helper-pkg-xyz-nonexistent',
      ecosystem: 'pypi'
    });
    expect(result.hallucinated).toBe(true);
    expect(result).toMatchObject({ status: 'not_in_snapshot', source: 'bloom_filter', trust_assessed: false });
    expect(result.recommendation).toMatch(/absent from bundled data/i);
    expect(result.recommendation).not.toMatch(/not found in registry/i);
  });

  it('should detect rails as legitimate rubygems package via bloom filter', async () => {
    const result = await client.callTool('check_package', {
      package_name: 'rails',
      ecosystem: 'rubygems'
    });
    expect(result.legitimate).toBe(true);
    expect(result.bloom_filter).toBe(true);
  });

  // npm ecosystem with bloom filter
  it('should detect express as legitimate npm package', async () => {
    const result = await client.callTool('check_package', {
      package_name: 'express',
      ecosystem: 'npm'
    });
    expect(result.legitimate).toBe(true);
    expect(result.bloom_filter).toBe(true);
  });

  // Text-based ecosystems (dart, crates)
  it('distinguishes exact list matches from SDK and Bloom filter matches', async () => {
    const result = await client.callTool('check_package', {
      package_name: 'http',
      ecosystem: 'dart'
    });
    expect(result).toMatchObject({ status: 'matched', source: 'bundled_list', trust_assessed: false });
    expect(result.recommendation).toMatch(/safety was not assessed/i);
    expect(result.recommendation).not.toMatch(/safe to use|exists in registry/i);
  });

  it('reports Flutter as an SDK match without a registry claim', async () => {
    const result = await client.callTool('check_package', {
      package_name: 'flutter',
      ecosystem: 'dart'
    });
    expect(result.legitimate).toBe(true);
    expect(result.hallucinated).toBe(false);
    expect(result.confidence).toBe('high');
    expect(result).toMatchObject({ status: 'matched', source: 'dart_sdk', trust_assessed: false });
    expect(result.recommendation).toMatch(/Flutter SDK/);
    expect(result.recommendation).not.toMatch(/safe to use|exists in registry/i);
  });

  it('should detect flutter_test as legitimate dart package', async () => {
    const result = await client.callTool('check_package', {
      package_name: 'flutter_test',
      ecosystem: 'dart'
    });
    expect(result.legitimate).toBe(true);
  });

  it('should report bloom_filter flag for bloom-based lookups', async () => {
    const result = await client.callTool('check_package', {
      package_name: 'numpy',
      ecosystem: 'pypi'
    });
    expect(result.bloom_filter).toBe(true);
    expect(result.confidence).toBe('medium');
  });

  it('should report confidence "high" for text-based ecosystems', async () => {
    const result = await client.callTool('check_package', {
      package_name: 'flutter',
      ecosystem: 'dart'
    });
    expect(result.confidence).toBe('high');
    expect(result.bloom_filter).toBe(false);
  });
});
