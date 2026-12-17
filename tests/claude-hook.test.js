import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInitHooks } from '../src/cli/init-hooks.js';
import { handleHook } from '../src/cli/claude-hook.js';
import { scanAgentPrompt } from '../src/tools/scan-prompt.js';

vi.mock('../src/tools/scan-prompt.js', () => ({ scanAgentPrompt: vi.fn() }));

let dir, file;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'hooks-'));
  file = join(dir, 'settings.json');
  vi.spyOn(console, 'log').mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
  rmSync(dir, { recursive: true, force: true });
});

it('migrates only owned hooks, preserves other settings and is idempotent', async () => {
  const custom = { matcher: 'Write', hooks: [{ type: 'command', command: 'echo agent-security-scanner-mcp' }] };
  const legacy = { matcher: 'Write|Edit|MultiEdit', command: 'npx agent-security-scanner-mcp scan-security "$TOOL_INPUT_FILE_PATH" --verbosity minimal' };
  const original = JSON.stringify({ theme: 'dark', hooks: { 'post-tool-use': [legacy], PostToolUse: [custom] } });
  writeFileSync(file, original);
  const args = ['--path', dir, '--with-prompt-guard'];
  await runInitHooks([...args, '--dry-run']);
  expect(readFileSync(file, 'utf8')).toBe(original);
  await runInitHooks(args);
  const settings = JSON.parse(readFileSync(file, 'utf8'));
  const command = { type: 'command', command: 'npx --no-install agent-security-scanner-mcp claude-hook' };
  expect(settings).toEqual({
    theme: 'dark',
    hooks: {
      PostToolUse: [custom, { matcher: 'Write|Edit|MultiEdit', hooks: [command] }],
      PreToolUse: [{ matcher: 'Bash', hooks: [command] }]
    }
  });
  await runInitHooks(['--path', dir]);
  expect(JSON.parse(readFileSync(file, 'utf8'))).toEqual(settings);
  const backups = readdirSync(dir).filter(f => f.includes('.bak-'));
  expect(backups).toHaveLength(1);
  expect(readFileSync(join(dir, backups[0]), 'utf8')).toBe(original);
});

it('leaves Bash checks opt-in', async () => {
  await runInitHooks(['--path', dir]);
  expect(JSON.parse(readFileSync(file, 'utf8')).hooks.PreToolUse).toBeUndefined();
});

it('uses the existing prompt decision, never grants permissions, and only advises after editing', async () => {
  const respond = action => scanAgentPrompt.mockResolvedValueOnce({ content: [{ text: JSON.stringify({ action }) }] });
  const bash = { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'echo hello' } };
  respond('ALLOW');
  expect(await handleHook(bash)).toEqual({});
  respond('BLOCK');
  expect((await handleHook(bash)).hookSpecificOutput.permissionDecision).toBe('deny');
  respond('BLOCK');
  const result = await handleHook({ hook_event_name: 'PostToolUse', tool_name: 'Edit', tool_input: { new_string: 'new text' } });
  expect(scanAgentPrompt).toHaveBeenLastCalledWith({ prompt_text: 'new text', verbosity: 'minimal' });
  expect(result.hookSpecificOutput).toEqual({ hookEventName: 'PostToolUse', additionalContext: expect.any(String) });
});

it('accepts JSON over stdin and keeps malformed input out of logs', () => {
  const run = input => spawnSync(process.execPath, ['index.js', 'claude-hook'], { input, encoding: 'utf8' });
  const good = run(JSON.stringify({ hook_event_name: 'PostToolUse', tool_name: 'Write', tool_input: { content: 'hello' } }));
  expect(good.status).toBe(0);
  expect(JSON.parse(good.stdout)).toEqual({});
  const bad = run('private event data');
  expect(bad.status).toBe(2);
  expect(bad.stdout + bad.stderr).not.toContain('private event data');
});
