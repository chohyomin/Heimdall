"""Verify checksums and basic cohort consistency in the handoff bundle."""

import csv
import hashlib
import json
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[1]


def main():
    manifest = ROOT / 'SHA256SUMS.txt'
    entries = {}
    for line in manifest.read_text(encoding='utf-8').splitlines():
        digest, name = line.split('  ', 1)
        path = PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts or ':' in name or '\\' in name or name in entries:
            raise ValueError(f'Invalid manifest path: {name}')
        entries[name] = digest
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f'Checksum mismatch: {name}')
    with (ROOT / 'evidence/independent-summary.csv').open(encoding='utf-8', newline='') as stream:
        rows = list(csv.DictReader(stream))
    summary = json.loads((ROOT / 'evidence/independent-summary.json').read_text(encoding='utf-8'))
    expected = {(order, mode) for order, modes in summary['rounds'].items() for mode in modes}
    if len(rows) != 12 or {(r['round'], r['mode']) for r in rows} != expected:
        raise ValueError('Independent summary does not cover two rounds of six modes')
    for row in rows:
        quality = summary['rounds'][row['round']][row['mode']]['quality']
        if quality['total'] != 40 or any(int(row[k]) != quality[k] for k in ('TP', 'TN', 'FP', 'FN')):
            raise ValueError(f'Independent CSV and JSON counts differ for {row["mode"]}')
    print(f'Verified {len(entries)} checksums and {len(rows)} independent comparison rows.')


if __name__ == '__main__':
    main()
