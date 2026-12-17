import { z } from "zod";
import { readFileSync, existsSync } from "fs";
import { lookupPackageName, getTotalPackages } from './check-package.js';

// Package import patterns by ecosystem
const IMPORT_PATTERNS = {
  dart: [
    /import\s+['"]package:([^\/'"]+)/g,
    /dependencies:\s*\n(?:\s+(\w+):\s*[\^~]?[\d.]+\n)+/g
  ],
  perl: [
    /use\s+([\w:]+)/g,
    /require\s+([\w:]+)/g
  ],
  raku: [
    /use\s+([\w:]+)/g,
    /need\s+([\w:]+)/g
  ],
  npm: [
    /require\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
    /from\s+['"]([^'"]+)['"]/g,
    /import\s+['"]([^'"]+)['"]/g
  ],
  pypi: [
    /^import\s+([\w]+)/gm,
    /^from\s+([\w]+)/gm
  ],
  rubygems: [
    /require\s+['"]([^'"]+)['"]/g,
    /gem\s+['"]([^'"]+)['"]/g,
    /require_relative\s+['"]([^'"]+)['"]/g
  ],
  crates: [
    /use\s+([\w_]+)/g,
    /extern\s+crate\s+([\w_]+)/g,
    /^\s*[\w_-]+\s*=/gm  // Cargo.toml dependencies
  ]
};

// Extract package names from code
export function extractPackages(code, ecosystem) {
  const packages = new Set();
  const patterns = IMPORT_PATTERNS[ecosystem] || [];

  for (const pattern of patterns) {
    const regex = new RegExp(pattern.source, pattern.flags);
    let match;
    while ((match = regex.exec(code)) !== null) {
      const pkg = match[1];
      if (pkg && !pkg.startsWith('.') && !pkg.startsWith('/')) {
        // Normalize package name (handle scoped packages, subpaths)
        const basePkg = pkg.split('/')[0].replace(/^@/, '');
        packages.add(basePkg);
      }
    }
  }

  return Array.from(packages);
}

// Schema for scan_packages tool
export const scanPackagesSchema = {
  file_path: z.string().describe("Path to the file to scan"),
  ecosystem: z.enum(["dart", "perl", "raku", "npm", "pypi", "rubygems", "crates"]).describe("The package ecosystem (dart=pub.dev, perl=CPAN, raku=raku.land, npm=npmjs, pypi=PyPI, rubygems=RubyGems, crates=crates.io)"),
  verbosity: z.enum(['minimal', 'compact', 'full']).optional().describe("Response detail level: 'minimal' (counts only), 'compact' (default), 'full' (all details)")
};

// Handler for scan_packages tool
export async function scanPackages({ file_path, ecosystem, verbosity }) {
  if (!existsSync(file_path)) {
    return {
      content: [{ type: "text", text: JSON.stringify({ error: "File not found" }) }]
    };
  }

  const code = readFileSync(file_path, 'utf-8');
  const packages = extractPackages(code, ecosystem);

  const results = packages.map(pkg => lookupPackageName(pkg, ecosystem));

  const hallucinated = results.filter(r => r.hallucinated);
  const legitimate = results.filter(r => r.legitimate);
  const unknown = results.filter(r => r.status === "unknown");
  const totalKnown = getTotalPackages(ecosystem);

  // Determine verbosity (default: compact)
  const level = verbosity || 'compact';

  let summary;
  if (!packages.length) {
    summary = "No package names found.";
  } else if (unknown.length) {
    summary = `No bundled data available for ${unknown.length} package name(s).`;
  } else if (hallucinated.length) {
    summary = `${hallucinated.length} name(s) absent from bundled data. Check the current registry before use.`;
  } else {
    summary = "All names matched bundled data.";
  }
  if (results.some(r => r.status === "possible_match")) {
    summary += " Bloom filter matches may be false positives.";
  }
  const recommendation = `${summary} Package safety was not assessed.`;
  const base = { file: file_path, ecosystem, trust_assessed: false };

  let result;
  switch (level) {
    case 'minimal':
      result = {
        ...base,
        total: packages.length,
        hallucinated: hallucinated.length,
        legitimate: legitimate.length,
        unknown: unknown.length,
        message: recommendation
      };
      break;
    case 'full':
      result = {
        ...base,
        total_packages_found: packages.length,
        legitimate_count: legitimate.length,
        hallucinated_count: hallucinated.length,
        unknown_count: unknown.length,
        known_packages_in_registry: totalKnown,
        hallucinated_packages: hallucinated.map(r => r.package),
        legitimate_packages: legitimate.map(r => r.package),
        all_results: results,
        recommendation
      };
      break;
    case 'compact':
    default:
      result = {
        ...base,
        total_packages_found: packages.length,
        unknown_count: unknown.length,
        hallucinated_count: hallucinated.length,
        hallucinated_packages: hallucinated.map(r => r.package),
        legitimate_count: legitimate.length,
        recommendation
      };
  }

  return {
    content: [{
      type: "text",
      text: JSON.stringify(result, null, 2)
    }]
  };
}
