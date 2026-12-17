// src/tools/scan-project.js
import { z } from "zod";
import { existsSync, readFileSync, readdirSync, statSync } from "fs";
import { join, resolve, relative, extname, basename } from "path";
import { execFileSync } from "child_process";
import { scanSecurity } from './scan-security.js';
import { matchGlob, loadConfig, shouldExcludeFile, evaluatePolicy } from '../config.js';
import { summarizeCoverage } from '../lib/scan-coverage.js';

export const scanProjectSchema = {
  directory_path: z.string().describe("Path to the directory to scan"),
  recursive: z.boolean().optional().describe("Scan subdirectories recursively (default: true)"),
  include_patterns: z.array(z.string()).optional().describe("Glob patterns to include (e.g. ['**/*.py', '**/*.js'])"),
  exclude_patterns: z.array(z.string()).optional().describe("Glob patterns to exclude (e.g. ['*test*', 'vendor/**'])"),
  diff_only: z.boolean().optional().describe("Only scan git-changed files"),
  cross_file: z.boolean().optional().describe("Enable cross-file taint analysis (max 50 files)"),
  verbosity: z.enum(['minimal', 'compact', 'full']).optional().describe("Response detail level")
};

// Scannable file extensions
const SCANNABLE_EXTENSIONS = new Set([
  '.py', '.js', '.ts', '.tsx', '.jsx', '.java', '.go', '.rb', '.php',
  '.rs', '.c', '.cpp', '.cc', '.cxx', '.h', '.hpp', '.cs',
  '.tf', '.hcl', '.sql',
]);

// Directories pruned during the walk: VCS metadata, dependency trees, build
// artifacts, language/tool caches, and editor state. Hidden entries are NOT
// blanket-skipped — only names in this denylist are pruned — so that
// security-relevant dotpaths (e.g. .github/workflows) are still traversed.
const SKIP_DIRECTORIES = new Set([
  // VCS metadata
  '.git', '.svn', '.hg', '.bzr',
  // Dependencies / package trees
  'node_modules', 'vendor', 'bower_components',
  // Build / output artifacts
  'dist', 'build', 'out', 'target', 'coverage',
  // Python environments and caches
  '__pycache__', 'venv', 'env', '.venv',
  '.tox', '.nox', '.pytest_cache', '.mypy_cache', '.ruff_cache', '.hypothesis',
  // JS/TS framework and tooling caches
  '.next', '.nuxt', '.svelte-kit', '.turbo', '.parcel-cache', '.cache',
  // Package-manager caches
  '.yarn', '.pnpm-store', '.bundle', '.cargo', '.gradle',
  // Editor / IDE state
  '.idea', '.vscode', '.vs',
  // IaC state
  '.terraform',
]);

// Parse .gitignore into patterns
function parseGitignore(dirPath) {
  const gitignorePath = join(dirPath, '.gitignore');
  if (!existsSync(gitignorePath)) return [];

  try {
    const content = readFileSync(gitignorePath, 'utf-8');
    return content.split('\n')
      .map(line => line.trim())
      .filter(line => line && !line.startsWith('#'))
      .map(line => {
        // Normalize: remove trailing slash for directories
        if (line.endsWith('/')) return line.slice(0, -1) + '/**';
        return line;
      });
  } catch {
    return [];
  }
}

// Check if a file path matches gitignore patterns
function isGitignored(filePath, patterns) {
  const normalized = filePath.replace(/\\/g, '/');
  return patterns.some(pattern => matchGlob(normalized, pattern));
}

// Recursively walk a directory, respecting exclusions
function walkDirectory(dirPath, errors, options = {}) {
  const { recursive = true, includePatterns = [], excludePatterns = [], gitignorePatterns = [], config } = options;
  const files = [];

  function walk(currentDir) {
    let entries;
    try {
      entries = readdirSync(currentDir);
    } catch (err) {
      errors.push({ path: relative(dirPath, currentDir) || '.', reason: err.code || 'Cannot read directory' });
      return;
    }

    for (const entry of entries) {
      const fullPath = join(currentDir, entry);
      const relativePath = relative(dirPath, fullPath);

      let stat;
      try {
        stat = statSync(fullPath);
      } catch (err) {
        errors.push({ path: relativePath, reason: err.code || 'Cannot read file metadata' });
        continue;
      }

      if (stat.isDirectory()) {
        // Prune known heavy/internal dirs (incl. hidden ones like .git), but
        // do not blanket-skip every dotdir — security-relevant paths such as
        // .github/workflows must still be walked.
        if (SKIP_DIRECTORIES.has(entry)) continue;

        // Skip gitignored directories
        if (isGitignored(relativePath, gitignorePatterns)) continue;

        if (recursive) walk(fullPath);
      } else if (stat.isFile()) {
        const ext = extname(entry).toLowerCase();
        const base = basename(entry).toLowerCase();

        // Check extension or special filenames
        if (!SCANNABLE_EXTENSIONS.has(ext) && base !== 'dockerfile') continue;

        // Check gitignore
        if (isGitignored(relativePath, gitignorePatterns)) continue;

        // Check config exclusions
        if (config && shouldExcludeFile(relativePath, config)) continue;

        // Check include patterns (if specified, only include matching files)
        if (includePatterns.length > 0) {
          const matches = includePatterns.some(p => matchGlob(relativePath, p));
          if (!matches) continue;
        }

        // Check exclude patterns (if specified, skip matching files)
        if (excludePatterns.length > 0) {
          const excluded = excludePatterns.some(p => matchGlob(relativePath, p) || relativePath.includes(p) || entry.includes(p));
          if (excluded) continue;
        }

        files.push(fullPath);
      }
    }
  }

  walk(dirPath);
  return files;
}

// Get git-changed files in a directory
function getGitChangedFiles(dirPath, errors) {
  try {
    const output = execFileSync('git', ['diff', '--name-only', 'HEAD'], {
      cwd: dirPath, encoding: 'utf-8', timeout: 10000
    });
    const untrackedOutput = execFileSync('git', ['ls-files', '--others', '--exclude-standard'], {
      cwd: dirPath, encoding: 'utf-8', timeout: 10000
    });
    const allFiles = [...output.trim().split('\n'), ...untrackedOutput.trim().split('\n')]
      .filter(f => f.trim())
      .map(f => resolve(dirPath, f))
      .filter(f => existsSync(f));
    return [...new Set(allFiles)];
  } catch {
    errors.push({ path: '.', reason: 'Could not list changed files with Git' });
    return [];
  }
}

// Calculate security grade based on findings
function calculateGrade(totalIssues, totalFiles, errorCount) {
  const density = totalIssues / totalFiles;

  if (errorCount === 0 && density === 0) return 'A';
  if (errorCount === 0 && density < 0.5) return 'B';
  if (errorCount <= 2 && density < 1.5) return 'C';
  if (errorCount <= 5 && density < 3) return 'D';
  return 'F';
}

export async function scanProject({ directory_path, recursive, include_patterns, exclude_patterns, diff_only, cross_file, verbosity }) {
  const dirPath = resolve(directory_path);

  if (!existsSync(dirPath)) {
    return {
      content: [{ type: "text", text: JSON.stringify({
        error: "Directory not found", scan_status: 'not_scanned', files_scanned: 0, grade: null
      }) }]
    };
  }

  // Load config from directory
  const config = loadConfig(join(dirPath, 'dummy.js'));
  const gitignorePatterns = parseGitignore(dirPath);

  // Get files to scan
  const errors = [];
  let files;
  if (diff_only) {
    files = getGitChangedFiles(dirPath, errors);
  } else {
    files = walkDirectory(dirPath, errors, {
      recursive: recursive !== false,
      includePatterns: include_patterns || [],
      excludePatterns: exclude_patterns || [],
      gitignorePatterns,
      config
    });
  }

  // Filter to scannable extensions
  files = files.filter(f => {
    const ext = extname(f).toLowerCase();
    const base = basename(f).toLowerCase();
    return SCANNABLE_EXTENSIONS.has(ext) || base === 'dockerfile';
  });

  // Scan each file
  const scannedFiles = [];
  const semanticStatus = {};
  const allIssues = [];
  const byFile = {};
  const bySeverity = { error: 0, warning: 0, info: 0 };
  const byCategory = {};

  for (const filePath of files) {
    const relativePath = relative(dirPath, filePath);
    let parsed;
    try {
      const result = await scanSecurity({ file_path: filePath, verbosity: 'full' });
      parsed = JSON.parse(result.content[0].text);
    } catch (err) {
      errors.push({ path: relativePath, reason: err.message });
      continue;
    }
    if (parsed?.error || parsed?.skipped || parsed?.scan_status === 'not_scanned' || !Array.isArray(parsed?.issues)) {
      errors.push({ path: relativePath, reason: parsed?.error || parsed?.message || 'Invalid file result' });
      continue;
    }
    scannedFiles.push(relativePath);
    if (parsed.semantic_status) {
      semanticStatus[parsed.semantic_status] = (semanticStatus[parsed.semantic_status] || 0) + 1;
    }
    if (parsed.scan_status === 'partial') {
      errors.push({ path: relativePath, reason: parsed.message || 'Incomplete file result' });
    }
    byFile[relativePath] = parsed.issues.length;

    for (const issue of parsed.issues) {
      allIssues.push({ ...issue, file: relativePath });
      bySeverity[issue.severity] = (bySeverity[issue.severity] || 0) + 1;
      const category = issue.ruleId?.split('.')[0] || 'other';
      byCategory[category] = (byCategory[category] || 0) + 1;
    }
  }

  // Cross-file taint analysis (opt-in, max 50 files)
  let crossFileIssues = [];
  if (cross_file && files.length > 50) {
    errors.push({ path: '.', reason: 'Cross-file analysis skipped above the 50-file limit' });
  } else if (cross_file && files.length > 0) {
    try {
      const { runCrossFileAnalyzerAsync } = await import('../utils.js');
      if (typeof runCrossFileAnalyzerAsync === 'function') {
        const crossResults = await runCrossFileAnalyzerAsync(files);
        if (Array.isArray(crossResults)) {
          crossFileIssues = crossResults;
          for (const issue of crossFileIssues) {
            const relativePath = relative(dirPath, issue.file || '');
            allIssues.push({ ...issue, file: relativePath });
            bySeverity[issue.severity] = (bySeverity[issue.severity] || 0) + 1;
          }
        }
      }
    } catch {
      errors.push({ path: '.', reason: 'Cross-file analysis unavailable' });
    }
  }

  const coverage = summarizeCoverage({
    filesScanned: scannedFiles.length, errors, emptyMessage: 'No scannable files found. No grade assigned.'
  });
  const grade = coverage.scan_status === 'complete'
    ? calculateGrade(allIssues.length, scannedFiles.length, bySeverity.error)
    : null;
  const level = verbosity || 'compact';

  // Evaluate policy
  const policyResult = evaluatePolicy(
    { grade, scan_status: coverage.scan_status, by_severity: bySeverity, issues_count: allIssues.length },
    config
  );
  const summary = {
    directory: dirPath,
    ...coverage,
    grade,
    semantic_status: Object.keys(semanticStatus).length ? semanticStatus : undefined,
    policy_passed: policyResult.passed,
    policy_violations: policyResult.violations.length > 0 ? policyResult.violations : undefined
  };

  if (level === 'minimal') {
    return {
      content: [{ type: "text", text: JSON.stringify({
        ...summary,
        total: allIssues.length,
        critical: bySeverity.error,
        warning: bySeverity.warning,
        info: bySeverity.info,
        message: coverage.message || `Found ${allIssues.length} issue(s) across ${scannedFiles.length} files. Grade: ${grade}`
      }) }]
    };
  }

  if (level === 'compact') {
    // Show top issues per file, sorted by severity
    const topIssues = allIssues
      .sort((a, b) => {
        const order = { error: 0, warning: 1, info: 2 };
        return (order[a.severity] || 2) - (order[b.severity] || 2);
      })
      .slice(0, 50)
      .map(i => ({
        file: i.file,
        line: (i.line || 0) + 1,
        ruleId: i.ruleId,
        severity: i.severity,
        message: i.message
      }));

    return {
      content: [{ type: "text", text: JSON.stringify({
        ...summary,
        issues_count: allIssues.length,
        by_severity: bySeverity,
        by_category: byCategory,
        cross_file_issues: crossFileIssues.length > 0 ? crossFileIssues.length : undefined,
        issues: topIssues
      }, null, 2) }]
    };
  }

  // full
  return {
    content: [{ type: "text", text: JSON.stringify({
      ...summary,
      issues_count: allIssues.length,
      by_severity: bySeverity,
      by_category: byCategory,
      by_file: byFile,
      cross_file_issues: crossFileIssues.length > 0 ? crossFileIssues : undefined,
      issues: allIssues,
      scanned_files: scannedFiles
    }, null, 2) }]
  };
}
