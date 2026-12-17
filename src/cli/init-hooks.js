// src/cli/init-hooks.js
// CLI command: init-hooks
// Install local prompt checks for Claude Code edits and optional Bash commands.

import { existsSync, readFileSync, writeFileSync, copyFileSync, mkdirSync } from 'fs';
import { join } from 'path';

// Fixed commands receive JSON over stdin. Never put tool input in a shell command.
const hookCommand = 'npx --no-install agent-security-scanner-mcp claude-hook';
const managed = [
  {
    event: 'PostToolUse', matcher: 'Write|Edit|MultiEdit', legacy: 'post-tool-use',
    previous: 'npx agent-security-scanner-mcp scan-security "$TOOL_INPUT_FILE_PATH" --verbosity minimal'
  },
  {
    event: 'PreToolUse', matcher: 'Bash', legacy: 'pre-tool-use',
    previous: 'npx agent-security-scanner-mcp scan-prompt "$TOOL_INPUT_COMMAND" --verbosity minimal'
  }
];

function mergeHooks(existing, withPromptGuard) {
  if (!existing || typeof existing !== 'object' || Array.isArray(existing)) {
    throw new Error('Expected hooks to be a JSON object. Settings unchanged.');
  }
  const hooks = { ...existing };
  for (const { event, matcher, legacy, previous } of managed) {
    const groups = hooks[event] ?? [];
    const oldGroups = hooks[legacy] ?? [];
    if (!Array.isArray(groups) || !Array.isArray(oldGroups)) {
      throw new Error('Expected hook entries to be arrays. Settings unchanged.');
    }
    const keep = oldGroups.filter(group => !(group?.matcher === matcher && group.command === previous));
    const upgrading = keep.length !== oldGroups.length;
    if (upgrading) {
      if (keep.length) hooks[legacy] = keep;
      else delete hooks[legacy];
    }
    // Retain a previously opted-in Bash guard when updating the write hook.
    if (event === 'PreToolUse' && !withPromptGuard && !upgrading) continue;
    const installed = groups.some(group => group?.matcher === matcher && Array.isArray(group.hooks) &&
      group.hooks.some(h => h?.type === 'command' && h.command === hookCommand));
    if (!installed) {
      hooks[event] = [...groups, { matcher, hooks: [{ type: 'command', command: hookCommand }] }];
    }
  }
  return hooks;
}

function backupTimestamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

function parseFlags(args) {
  const flags = { dryRun: false, path: null, withPromptGuard: false };
  let i = 0;
  while (i < args.length) {
    const arg = args[i];
    if (arg === '--dry-run') flags.dryRun = true;
    else if (arg === '--path' && i + 1 < args.length) flags.path = args[++i];
    else if (arg === '--with-prompt-guard') flags.withPromptGuard = true;
    i++;
  }
  return flags;
}

export async function runInitHooks(args) {
  const flags = parseFlags(args);

  console.log('\n  Agentic Security - Claude Code Hooks Setup\n');

  const settingsDir = flags.path || join(process.cwd(), '.claude');
  const settingsPath = join(settingsDir, 'settings.json');

  console.log(`  Settings: ${settingsPath}`);
  // Read existing settings
  let existing = {};
  let fileExisted = false;
  if (existsSync(settingsPath)) {
    fileExisted = true;
    try {
      existing = JSON.parse(readFileSync(settingsPath, 'utf-8'));
    } catch (e) {
      console.error(`  ERROR: Invalid JSON in ${settingsPath}`);
      console.error(`  ${e.message}\n`);
      process.exit(1);
    }
  }

  if (!existing || typeof existing !== 'object' || Array.isArray(existing)) {
    throw new Error('Expected a settings object. Settings unchanged.');
  }
  const mergedHooks = mergeHooks(existing.hooks ?? {}, flags.withPromptGuard);
  const merged = { ...existing, hooks: mergedHooks };
  const output = JSON.stringify(merged, null, 2) + '\n';

  if (flags.dryRun) {
    console.log('  [dry-run] Would write:\n');
    console.log('  ' + output.split('\n').join('\n  '));
    console.log('  No changes made.\n');
    return;
  }

  if (JSON.stringify(existing) === JSON.stringify(merged)) {
    console.log('  Scanner hooks already configured. No changes made.');
    return;
  }

  if (!existsSync(settingsDir)) {
    mkdirSync(settingsDir, { recursive: true });
    console.log(`  Created directory: ${settingsDir}`);
  }

  if (fileExisted) {
    const backupPath = `${settingsPath}.bak-${backupTimestamp()}`;
    copyFileSync(settingsPath, backupPath);
    console.log(`  Backup: ${backupPath}`);
  }

  writeFileSync(settingsPath, output);
  console.log(`  Wrote: ${settingsPath}\n`);

  console.log('  PostToolUse checks inserted text for prompt risks after edits. It cannot undo writes.');
  if (mergedHooks.PreToolUse?.some(g => Array.isArray(g?.hooks) && g.hooks.some(h => h?.command === hookCommand))) {
    console.log('  PreToolUse checks proposed Bash commands before execution.');
  }
  console.log('  Keep the scanner installed locally for npx --no-install. Restart Claude Code.');
}
