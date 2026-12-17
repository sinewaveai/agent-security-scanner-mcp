import { z } from "zod";
import { readFileSync, existsSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import bloomFilters from "bloom-filters";
const { BloomFilter } = bloomFilters;
import { findSimilarPackages, checkDependencyConfusion } from '../typosquat.js';

// Handle both ESM and CJS bundling (Smithery bundles to CJS)
let __dirname;
try {
  __dirname = dirname(fileURLToPath(import.meta.url));
} catch {
  __dirname = process.cwd();
}

// Load legitimate package lists into memory (hash sets for O(1) lookup)
const LEGITIMATE_PACKAGES = {
  dart: new Set(),
  perl: new Set(),
  raku: new Set(),
  npm: new Set(),
  pypi: new Set(),
  rubygems: new Set(),
  crates: new Set()
};

// Bloom filters for large package lists (memory-efficient probabilistic lookup)
const BLOOM_FILTERS = {
  npm: null,
  pypi: null,
  rubygems: null
};

// Flutter/Dart SDK packages are legitimate dependencies even though they do
// not appear in the pub.dev package dump used for the text-based lookup.
const DART_SDK_PACKAGES = new Set([
  'flutter',
  'flutter_test',
  'flutter_driver',
  'flutter_localizations',
  'flutter_web_plugins',
  'integration_test',
]);

// Load package lists on startup
export function loadPackageLists() {
  const packagesDir = join(__dirname, '..', '..', 'packages');

  for (const ecosystem of Object.keys(LEGITIMATE_PACKAGES)) {
    const filePath = join(packagesDir, `${ecosystem}.txt`);
    try {
      if (existsSync(filePath)) {
        const content = readFileSync(filePath, 'utf-8');
        const packages = content.split('\n').filter(p => p.trim());
        LEGITIMATE_PACKAGES[ecosystem] = new Set(packages);
        console.error(`Loaded ${packages.length} ${ecosystem} packages`);
      }
    } catch (error) {
      console.error(`Warning: Could not load ${ecosystem} packages: ${error.message}`);
    }
  }

  // Load bloom filters for large ecosystems (npm, pypi, rubygems)
  for (const ecosystem of Object.keys(BLOOM_FILTERS)) {
    const bloomPath = join(packagesDir, `${ecosystem}-bloom.json`);
    try {
      if (existsSync(bloomPath)) {
        const bloomData = JSON.parse(readFileSync(bloomPath, 'utf-8'));
        BLOOM_FILTERS[ecosystem] = BloomFilter.fromJSON(bloomData);
        console.error(`Loaded ${ecosystem} bloom filter (${bloomData._size} bits)`);
      }
    } catch (error) {
      console.error(`Warning: Could not load ${ecosystem} bloom filter: ${error.message}`);
    }
  }
}

// Check if a package is hallucinated
export function isHallucinated(packageName, ecosystem) {
  if (ecosystem === 'dart' && DART_SDK_PACKAGES.has(packageName)) {
    return { hallucinated: false, sdkPackage: true };
  }

  const legitPackages = LEGITIMATE_PACKAGES[ecosystem];

  // First check Set-based lookup (exact match)
  if (legitPackages && legitPackages.size > 0) {
    return { hallucinated: !legitPackages.has(packageName) };
  }

  // Fall back to bloom filter for large ecosystems (npm, pypi, rubygems)
  const bloomFilter = BLOOM_FILTERS[ecosystem];
  if (bloomFilter) {
    // Bloom filter: false = definitely not in set, true = probably in set
    const mightExist = bloomFilter.has(packageName);
    return {
      hallucinated: !mightExist,
      bloomFilter: true,
      note: mightExist ? "Possible match in the bundled Bloom filter" : "Name absent from the bundled Bloom filter"
    };
  }

  return { unknown: true, reason: `No package list loaded for ${ecosystem}` };
}

// Keep the legacy booleans and confidence scoped to the offline name lookup.
// Neither a list entry nor a Bloom filter match establishes publisher trust.
export function lookupPackageName(packageName, ecosystem) {
  const check = isHallucinated(packageName, ecosystem);
  const base = { package: packageName, trust_assessed: false };
  if (check.unknown) {
    return { ...base, status: "unknown", source: null, reason: check.reason };
  }
  return {
    ...base,
    status: check.hallucinated ? "not_in_snapshot" : check.bloomFilter ? "possible_match" : "matched",
    source: check.sdkPackage ? "dart_sdk" : check.bloomFilter ? "bloom_filter" : "bundled_list",
    legitimate: !check.hallucinated,
    hallucinated: check.hallucinated,
    confidence: check.bloomFilter ? "medium" : "high",
    bloom_filter: !!check.bloomFilter
  };
}

// Get total packages count for an ecosystem
export function getTotalPackages(ecosystem) {
  return LEGITIMATE_PACKAGES[ecosystem]?.size || 0;
}

// Get all package stats
export function getPackageStats() {
  const stats = Object.entries(LEGITIMATE_PACKAGES).map(([ecosystem, packages]) => {
    const bloomFilter = BLOOM_FILTERS[ecosystem];
    const setSize = packages.size;
    const hasBloom = !!bloomFilter;
    return {
      ecosystem,
      packages_loaded: setSize,
      bloom_filter_loaded: hasBloom,
      status: setSize > 0 ? 'ready' : hasBloom ? 'ready (bloom filter)' : 'not loaded'
    };
  });

  const totalSet = stats.reduce((sum, s) => sum + s.packages_loaded, 0);
  const bloomEcosystems = stats.filter(s => s.bloom_filter_loaded).map(s => s.ecosystem);

  return {
    package_lists: stats,
    total_packages: totalSet,
    bloom_filter_ecosystems: bloomEcosystems,
    note: bloomEcosystems.length > 0
      ? `Bloom filters provide coverage for: ${bloomEcosystems.join(', ')} (not counted in total_packages)`
      : undefined
  };
}

// Schema for check_package tool
export const checkPackageSchema = {
  package_name: z.string().describe("The package name to look up in bundled data"),
  ecosystem: z.enum(["dart", "perl", "raku", "npm", "pypi", "rubygems", "crates"]).describe("The package ecosystem (dart=pub.dev, perl=CPAN, raku=raku.land, npm=npmjs, pypi=PyPI, rubygems=RubyGems, crates=crates.io)")
};

// Handler for check_package tool
export async function checkPackage({ package_name, ecosystem }) {
  const result = lookupPackageName(package_name, ecosystem);

  if (result.status === "unknown") {
    return {
      content: [{
        type: "text",
        text: JSON.stringify({
          ...result,
          ecosystem,
          suggestion: "Load package list or verify manually at the package registry"
        }, null, 2)
      }]
    };
  }

  let summary = "Name found in the bundled package list.";
  if (result.hallucinated) {
    summary = "Name absent from bundled data. Check the current registry for this name.";
  } else if (result.status === "possible_match") {
    summary = "Possible match in the bundled Bloom filter. Confirm the name in the current registry.";
  } else if (result.source === "dart_sdk") {
    summary = "Name matches a Flutter SDK package.";
  }
  const response = {
    ...result,
    ecosystem,
    total_known_packages: getTotalPackages(ecosystem),
    recommendation: `${summary} Package safety was not assessed. Review the publisher and contents before use.`
  };

  // If package not found, check for typosquatting
  if (result.hallucinated) {
    const similar = findSimilarPackages(package_name, ecosystem);
    if (similar.length > 0) {
      response.typosquatting = {
        similar_packages: similar,
        warning: `Package '${package_name}' is similar to known packages. This could be a typosquatting attack.`
      };
    }
  }

  // Check for dependency confusion risk regardless of existence
  const confusionCheck = checkDependencyConfusion(package_name);
  if (confusionCheck.risk) {
    response.dependency_confusion = {
      risk: true,
      warning: confusionCheck.warning
    };
  }

  return {
    content: [{
      type: "text",
      text: JSON.stringify(response, null, 2)
    }]
  };
}
