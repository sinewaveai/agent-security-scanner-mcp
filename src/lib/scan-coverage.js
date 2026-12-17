// Report only completed work. An empty result and a clean scan are different outcomes.
export function summarizeCoverage({ filesScanned, errors = [], capped = false, emptyMessage }) {
  const coverage = { files_scanned: filesScanned, scan_status: 'complete' };
  if (errors.length) coverage.scan_errors = errors;

  if (filesScanned === 0) {
    coverage.scan_status = 'not_scanned';
    coverage.message = errors.length
      ? 'No files could be scanned. See scan_errors. No grade assigned.'
      : (emptyMessage || 'No eligible files found. No grade assigned.');
  } else if (errors.length || capped) {
    coverage.scan_status = 'partial';
    const reasons = [];
    if (capped) reasons.push('File limit reached.');
    if (errors.length) reasons.push('Some inputs could not be processed. See scan_errors.');
    coverage.message = `${reasons.join(' ')} No grade assigned.`;
  }
  return coverage;
}
