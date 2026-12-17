import { z } from 'zod';
import { existsSync, readFileSync } from 'fs';
import { discoverDependencies } from '../lib/lockfile-parsers.js';
import { componentFromBomComponent } from '../lib/sbom-component.js';
import { lookupPackageName } from './check-package.js';

// Ecosystems supported by the hallucination checker (bloom filters + text sets)
const SUPPORTED_ECOSYSTEMS = new Set(['npm', 'pypi', 'rubygems', 'dart', 'perl', 'raku', 'crates']);

export const sbomHallucinationsSchema = {
  directory_path: z.string().optional().describe('Path to project root (generates fresh SBOM)'),
  sbom_path: z.string().optional().describe('Path to existing SBOM file'),
  verbosity: z.enum(['minimal', 'compact', 'full']).optional().describe('Response detail level (default: compact)'),
};

export async function sbomCheckHallucinations({ directory_path, sbom_path, verbosity }) {
  // Enforce exactly one of directory_path or sbom_path
  if (directory_path && sbom_path) {
    return error('Provide either directory_path or sbom_path, not both.');
  }
  if (!directory_path && !sbom_path) {
    return error('Provide either directory_path or sbom_path.');
  }

  // Load or generate components
  let components;
  if (sbom_path) {
    if (!existsSync(sbom_path)) return error(`SBOM file not found: ${sbom_path}`);
    let bom;
    try {
      bom = JSON.parse(readFileSync(sbom_path, 'utf-8'));
    } catch {
      return error(`Failed to parse SBOM: ${sbom_path}`);
    }
    components = (bom.components || []).map(componentFromBomComponent);
  } else {
    if (!existsSync(directory_path)) return error(`Directory not found: ${directory_path}`);
    const componentList = discoverDependencies(directory_path);
    components = componentList.components;
  }

  const response = summarizePackageNames(components, verbosity);
  return {
    content: [{ type: 'text', text: JSON.stringify(response, null, 2) }],
  };
}

// Share the same offline name checks and coverage counts with compliance reports.
export function summarizePackageNames(components, verbosity = 'compact') {
  const hallucinated = [];
  const unsupported = [];
  const legitimate = [];

  for (const { name, version, ecosystem } of components) {
    const entry = { name, version, ecosystem };
    if (!SUPPORTED_ECOSYSTEMS.has(ecosystem)) {
      const reason = `Bundled name lookup is not available for ${ecosystem}.`;
      unsupported.push({ ...entry, status: 'unsupported_ecosystem', reason, message: reason });
      continue;
    }

    const result = lookupPackageName(name, ecosystem);
    entry.status = result.status;
    entry.source = result.source;
    if (result.status === 'unknown') {
      unsupported.push({ ...entry, reason: result.reason, message: result.reason });
    } else if (result.hallucinated) {
      hallucinated.push({ ...entry, confidence: result.confidence, similar_packages: [] });
    } else {
      legitimate.push(entry);
    }
  }

  const summary = {
    trust_assessed: false,
    total_checked: components.length,
    legitimate_count: legitimate.length,
    hallucinated_count: hallucinated.length,
    unsupported_count: unsupported.length,
  };
  if (verbosity !== 'minimal') {
    summary.hallucinated_packages = hallucinated;
    summary.unsupported_packages = unsupported;
  }
  if (verbosity === 'full') summary.legitimate_packages = legitimate;
  return summary;
}

function error(msg) {
  return { content: [{ type: 'text', text: JSON.stringify({ error: msg }) }] };
}
