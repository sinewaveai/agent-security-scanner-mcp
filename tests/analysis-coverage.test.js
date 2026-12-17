import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanSecurity } from '../src/tools/scan-security.js';
import { scanProject } from '../src/tools/scan-project.js';
import { runAnalyzerAsync } from '../src/utils.js';
import { isSemanticAnalysisAvailable, runSemanticAnalysis } from '../src/semantic-integration.js';
import { loadHistory, getTrends } from '../src/history.js';
import { buildThreatModel } from '../src/cli/report.js';

vi.mock('../src/utils.js', async (original) => ({
  ...await original(), runAnalyzerAsync: vi.fn(), getEngineMode: () => 'ast'
}));
vi.mock('../src/semantic-integration.js', () => ({
  isSemanticAnalysisAvailable: vi.fn(), runSemanticAnalysis: vi.fn()
}));

let dir, file;
const parse = result => JSON.parse(result.content[0].text);
const cli = (...args) => spawnSync(process.execPath, ['index.js', ...args], { encoding: 'utf8' });
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'coverage-'));
  file = join(dir, 'one.js');
  vi.resetAllMocks();
  runAnalyzerAsync.mockResolvedValue([]);
  isSemanticAnalysisAvailable.mockReturnValue(false);
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

it.each(['minimal', 'compact', 'full'])('distinguishes optional and required semantic coverage in %s', async verbosity => {
  writeFileSync(file, 'const n = 1;');
  const options = { file_path: file, verbosity };
  expect(parse(await scanSecurity({ ...options, engine: 'semantic' }))).toMatchObject({
    scan_status: 'not_scanned', semantic_status: 'unavailable', error: expect.any(String)
  });
  expect(runAnalyzerAsync).not.toHaveBeenCalled();
  expect(parse(await scanSecurity({ ...options, engine: 'all' }))).toMatchObject({
    scan_status: 'partial', semantic_status: 'unavailable'
  });
  expect(parse(await scanProject({ directory_path: dir, verbosity }))).toMatchObject({
    scan_status: 'complete', files_scanned: 1, grade: 'A', semantic_status: { unavailable: 1 }
  });
  expect(runSemanticAnalysis).not.toHaveBeenCalled();
});

it('keeps primary results but withholds the grade after a semantic runtime failure', async () => {
  writeFileSync(file, 'const n = 1;');
  isSemanticAnalysisAvailable.mockReturnValue(true);
  runSemanticAnalysis.mockRejectedValue(new Error('parser failure'));
  runAnalyzerAsync.mockResolvedValue([{ ruleId: 'test', severity: 'info', line: 0, message: 'fixture' }]);
  const project = parse(await scanProject({ directory_path: dir, verbosity: 'full' }));
  expect(project).toMatchObject({
    grade: null, policy_passed: false, scan_status: 'partial', semantic_status: { failed: 1 },
    scanned_files: ['one.js'], issues_count: 1
  });
  const sarif = parse(await scanSecurity({ file_path: file, output_format: 'sarif' }));
  expect(sarif.runs[0].properties.semantic_status).toBe('failed');
  expect(sarif.runs[0].invocations[0].executionSuccessful).toBe(false);
  expect(buildThreatModel(project)).toBeNull();
});

it('excludes skipped, malformed and failed inputs from coverage without dropping successful files', async () => {
  for (const path of ['one.js', 'two.js', 'three.js', 'four.js']) writeFileSync(join(dir, path), '');
  writeFileSync(join(dir, 'large.js'), ' '.repeat(1024 * 1024 + 1));
  runAnalyzerAsync.mockImplementation(async path => {
    if (path.endsWith('two.js')) return { error: 'unavailable' };
    if (path.endsWith('three.js')) throw new Error('timeout');
    if (path.endsWith('four.js')) return null;
    return [];
  });
  const output = parse(await scanProject({ directory_path: dir, verbosity: 'full' }));
  expect(output).toMatchObject({
    scan_status: 'partial', files_scanned: 1, grade: null, policy_passed: false, scanned_files: ['one.js']
  });
  expect(output.scan_errors.map(e => e.path).sort()).toEqual(['four.js', 'large.js', 'three.js', 'two.js']);
});

it('does not create a grade or trend for an empty directory in the CLI, HTML or history', () => {
  const project = cli('scan-project', dir);
  expect(project.status).toBe(2);
  expect(JSON.parse(project.stdout)).toMatchObject({ grade: null, scan_status: 'not_scanned' });
  const report = cli('report', dir);
  expect(report.status).toBe(2);
  expect(report.stdout).toContain('Grade: N/A');
  expect(readFileSync(join(dir, '.scanner', 'report.html'), 'utf8')).toContain('No grade assigned');
  expect(loadHistory(dir)[0]).toMatchObject({ grade: null, scan_status: 'not_scanned' });
  expect(getTrends(dir)).toEqual({ grades: [], issues: [] });
  const json = cli('report', dir, '--json', '--threat-model');
  expect(json.status).toBe(2);
  expect(JSON.parse(json.stdout)).toMatchObject({ grade: null, diff: null, threat_model: null });
});

it('uses CLI exit 2 for unavailable inputs and 1 for a missing name at minimal verbosity', () => {
  expect(cli('scan-security', file).status).toBe(2);
  expect(cli('scan-packages', file, 'npm').status).toBe(2);
  writeFileSync(file, 'import lib from "example-name-absent-from-offline-data-7229";');
  const result = cli('scan-packages', file, 'npm', '--verbosity', 'minimal');
  expect(JSON.parse(result.stdout)).toMatchObject({ hallucinated: 1, trust_assessed: false });
  expect(result.status).toBe(1);
});
