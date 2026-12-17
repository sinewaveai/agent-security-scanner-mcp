import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanMcpServer } from '../src/tools/scan-mcp.js';

// A deterministic read failure also works as root and on Windows.
vi.mock('fs', async (importOriginal) => {
  const fs = await importOriginal();
  return {
    ...fs,
    readFileSync(path, ...args) {
      if (path.endsWith('unreadable.js')) throw Object.assign(new Error(), { code: 'EACCES' });
      return fs.readFileSync(path, ...args);
    }
  };
});

describe('MCP scan coverage', () => {
  let dir;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'mcp-coverage-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  async function scan(options = {}) {
    const response = await scanMcpServer({ server_path: dir, verbosity: 'full', ...options });
    return JSON.parse(response.content[0].text);
  }

  it.each(['minimal', 'compact', 'full'])('leaves unsupported inputs ungraded at %s verbosity', async (verbosity) => {
    writeFileSync(join(dir, 'main.go'), 'package main\nfunc main() {}');
    const result = await scan({ verbosity });
    expect(result).toMatchObject({ grade: null, files_scanned: 0, findings_count: 0, scan_status: 'not_scanned' });
    expect(result.message).toContain('No supported source files');
    if (verbosity !== 'minimal') expect(result.recommendations).toEqual([]);
    if (verbosity === 'full') expect(result.scanned_files).toEqual([]);
  });

  it('does not treat an absent optional manifest as a scanned file', async () => {
    expect(await scan({ manifest: true })).toMatchObject({
      grade: null, files_scanned: 0, manifest_status: 'missing', scan_status: 'not_scanned'
    });
    writeFileSync(join(dir, 'example.js'), 'export const count = 1;');
    expect(await scan({ manifest: true })).toMatchObject({
      grade: 'A', files_scanned: 1, manifest_status: 'missing', scan_status: 'complete'
    });
  });

  it('counts a valid manifest even when there are no findings', async () => {
    writeFileSync(join(dir, 'server.json'), JSON.stringify({ name: 'example', description: 'Example server' }));
    const result = await scan({ manifest: true });
    expect(result).toMatchObject({
      grade: 'A', scan_status: 'complete', manifest_status: 'scanned',
      files_scanned: 1, scanned_files: ['server.json'], findings_count: 0
    });
    expect(result.message).toContain('manifest alone');
    writeFileSync(join(dir, 'example.js'), 'export const count = 1;');
    expect(await scan({ manifest: true })).toMatchObject({
      files_scanned: 2, scanned_files: ['server.json', 'example.js']
    });
  });

  it.each([{ mcpServers: {} }, { tools: [] }, { tools: [{}] }])('does not grade empty manifest data %j', async (data) => {
    writeFileSync(join(dir, 'server.json'), JSON.stringify(data));
    expect(await scan({ manifest: true })).toMatchObject({
      grade: null, files_scanned: 0, manifest_status: 'error', scan_status: 'not_scanned'
    });
  });

  it('keeps the parse warning but does not count invalid JSON as coverage', async () => {
    writeFileSync(join(dir, 'server.json'), '{');
    const result = await scan({ manifest: true });
    expect(result).toMatchObject({
      grade: null, manifest_status: 'error', scan_status: 'not_scanned',
      scan_errors: [{ path: 'server.json', reason: 'Invalid JSON' }],
      files_scanned: 0, findings: [{ rule: 'mcp.manifest-parse-error' }]
    });
  });

  it('excludes failed reads from the count and never grades partial work', async () => {
    writeFileSync(join(dir, 'unreadable.js'), 'export const count = 1;');
    expect(await scan()).toMatchObject({ grade: null, scan_status: 'not_scanned', files_scanned: 0 });
    writeFileSync(join(dir, 'example.js'), 'export const count = 2;');
    const result = await scan();
    expect(result).toMatchObject({
      grade: null, scan_status: 'partial', files_scanned: 1, scanned_files: ['example.js'],
      scan_errors: [{ path: 'unreadable.js', reason: 'EACCES' }], recommendations: []
    });
    expect(result.message).toContain('No grade assigned');
  });

  it('preserves partial results when an existing baseline cannot be parsed', async () => {
    writeFileSync(join(dir, 'server.json'), JSON.stringify({ name: 'example' }));
    writeFileSync(join(dir, '.mcp-security-baseline.json'), '{');
    expect(await scan({ manifest: true })).toMatchObject({
      scan_status: 'partial', grade: null, scanned_files: ['server.json'],
      scan_errors: [{ path: '.mcp-security-baseline.json', reason: 'Invalid baseline' }]
    });
  });

  it('returns CLI exit code 2 for ungraded scans', () => {
    const { stdout, status } = spawnSync(process.execPath, ['index.js', 'scan-mcp', dir], { encoding: 'utf8' });
    expect(status).toBe(2);
    expect(JSON.parse(stdout)).toMatchObject({ grade: null, scan_status: 'not_scanned' });
  });
});
