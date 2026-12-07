"""Create reproducible CLEANED datasets for PhishShield+ from official UCI downloads.

Outputs:
  data/clean/phishing_urls_clean_6000.csv  (3000 per class; original examples)
  data/clean/sms_messages_clean.csv        (all unique labeled SMS; usually >5000)
  data/clean/cleaning_report.json

No URL is visited or scanned. Only dataset archives are downloaded.
Python 3.9+. No external Python packages needed.
"""
from __future__ import annotations

import csv
import io
import json
import random
import re
import sys
import urllib.error
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parent
RAW = BASE / 'data' / 'raw'
CLEAN = BASE / 'data' / 'clean'
RAW.mkdir(parents=True, exist_ok=True)
CLEAN.mkdir(parents=True, exist_ok=True)

URL_DATASET = (
    'https://archive.ics.uci.edu/static/public/967/'
    'phiusiil+phishing+url+dataset.zip'
)
SMS_DATASET = (
    'https://archive.ics.uci.edu/static/public/228/'
    'sms+spam+collection.zip'
)


def ensure_zip(path: Path, url: str) -> None:
    if path.exists():
        print(f'Using existing original archive: {path}')
        return
    print(f'Downloading from official UCI source: {url}')
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'PhishShieldPlus-academic-cleaner/1.0'})
        with urllib.request.urlopen(req, timeout=120) as remote, path.open('wb') as out:
            while True:
                piece = remote.read(1024 * 1024)
                if not piece:
                    break
                out.write(piece)
    except (OSError, urllib.error.URLError) as exc:
        path.unlink(missing_ok=True)
        raise RuntimeError(
            'Could not download original archive. Download the UCI ZIP manually '\
            f'and save it as: {path}\nURL: {url}\nProblem: {exc}'
        ) from exc
    if not zipfile.is_zipfile(path):
        path.unlink(missing_ok=True)
        raise RuntimeError(f'Download was not a valid ZIP: {url}')


def source_member(z: zipfile.ZipFile, basename: str) -> str:
    matches = [name for name in z.namelist() if Path(name).name.lower() == basename.lower()]
    if not matches:
        raise ValueError(f'Archive missing expected file: {basename}; files={z.namelist()}')
    return matches[0]


def normalized_url(url: str) -> str:
    # Keep path and query case: URLs may be case-sensitive there.
    # Lowercase only scheme and hostname for duplicate checking.
    url = url.strip()
    parts = urlsplit(url)
    if parts.scheme.lower() not in ('http', 'https') or not parts.hostname:
        return ''
    if any(ch.isspace() for ch in url) or len(url) > 4096:
        return ''
    host = parts.hostname.lower()
    if ':' in host and not host.startswith('['):
        host = f'[{host}]'
    port = f':{parts.port}' if parts.port is not None else ''
    auth = (parts.username + '@') if parts.username else ''
    path = parts.path or '/'
    return f'{parts.scheme.lower()}://{auth}{host}{port}{path}' + (
        f'?{parts.query}' if parts.query else ''
    )


def clean_urls(archive: Path, count_each: int = 3000) -> dict:
    rng = random.Random(42)
    kept: dict[str, tuple[str, str]] = {}
    ambiguous_urls: set[str] = set()  # Exclude every occurrence of conflicted URLs.
    counts = Counter()
    with zipfile.ZipFile(archive) as z:
        name = source_member(z, 'PhiUSIIL_Phishing_URL_Dataset.csv')
        with z.open(name) as raw:
            reader = csv.DictReader(io.TextIOWrapper(raw, encoding='utf-8-sig', errors='replace', newline=''))
            if not reader.fieldnames:
                raise ValueError('PhiUSIIL CSV has no header')
            columns = {col.strip().casefold(): col for col in reader.fieldnames}
            if 'url' not in columns or 'label' not in columns:
                raise ValueError(f'URL/label columns not found. Got {reader.fieldnames}')
            url_col, label_col = columns['url'], columns['label']
            for row in reader:
                counts['source_rows'] += 1
                url = (row.get(url_col) or '').strip()
                label = (row.get(label_col) or '').strip()
                if label not in {'0', '1'}:
                    counts['invalid_label'] += 1
                    continue
                try:
                    key = normalized_url(url)
                except (ValueError, UnicodeError):
                    key = ''
                if not key:
                    counts['invalid_url'] += 1
                    continue
                if key in ambiguous_urls:
                    counts['additional_ambiguous_url_rows'] += 1
                    continue
                if key in kept:
                    counts['duplicate_url'] += 1
                    if kept[key][1] != label:
                        counts['conflicting_label'] += 1
                        del kept[key]
                        ambiguous_urls.add(key)  # Block even if it appears again.
                    continue
                kept[key] = (url, label)

    counts['conflicted_unique_urls_excluded'] = len(ambiguous_urls)
    print(f'URL cleaning: excluded {len(ambiguous_urls)} URLs with conflicting labels.')
    by_label = {'0': [], '1': []}
    for _, (url, label) in kept.items():
        by_label[label].append((url, label))
    for label in ('0', '1'):
        if len(by_label[label]) < count_each:
            raise ValueError(f'Only {len(by_label[label])} unique URLs for label {label}; need {count_each}')
    sample = rng.sample(by_label['0'], count_each) + rng.sample(by_label['1'], count_each)
    rng.shuffle(sample)
    out = CLEAN / f'phishing_urls_clean_{2 * count_each}.csv'
    with out.open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.writer(f)
        writer.writerow(['url', 'label'])
        writer.writerows(sample)
    counts['unique_valid_urls'] = len(kept)
    counts['sample_phishing_label_0'] = count_each
    counts['sample_legitimate_label_1'] = count_each
    counts['sample_total'] = len(sample)
    counts['output'] = str(out.relative_to(BASE)) if out.is_relative_to(BASE) else str(out)
    return dict(counts)


def clean_sms(archive: Path) -> dict:
    unique: dict[str, tuple[str, str]] = {}
    ambiguous_messages: set[str] = set()
    counts = Counter()
    with zipfile.ZipFile(archive) as z:
        name = source_member(z, 'SMSSpamCollection')
        with z.open(name) as raw:
            reader = csv.reader(io.TextIOWrapper(raw, encoding='latin-1', errors='replace', newline=''), delimiter='\t')
            for row in reader:
                counts['source_rows'] += 1
                if len(row) < 2:
                    counts['invalid_row'] += 1
                    continue
                label, message = row[0].strip().casefold(), '\t'.join(row[1:]).strip()
                if label not in {'spam', 'ham'} or not message:
                    counts['invalid_or_empty'] += 1
                    continue
                # Preserve original message text; normalize for comparisons only.
                key = re.sub(r'\s+', ' ', message).strip().casefold()
                if key in ambiguous_messages:
                    counts['additional_ambiguous_sms_rows'] += 1
                    continue
                if key in unique:
                    counts['duplicate_sms'] += 1
                    if unique[key][1] != label:
                        counts['conflicting_label'] += 1
                        del unique[key]
                        ambiguous_messages.add(key)
                    continue
                unique[key] = (message, label)
    counts['conflicted_unique_sms_excluded'] = len(ambiguous_messages)
    print(f'SMS cleaning: excluded {len(ambiguous_messages)} messages with conflicting labels.')
    output = sorted(unique.values(), key=lambda pair: (pair[1], pair[0].casefold()))
    if len(output) <= 5000:
        raise ValueError(f'Only {len(output)} unique SMS records remain; fails instructor minimum (>5000).')
    out = CLEAN / 'sms_messages_clean.csv'
    with out.open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.writer(f)
        writer.writerow(['message', 'label'])
        writer.writerows(output)
    counts['unique_clean_messages'] = len(output)
    counts['ham'] = sum(label == 'ham' for _, label in output)
    counts['spam'] = sum(label == 'spam' for _, label in output)
    counts['output'] = str(out.relative_to(BASE)) if out.is_relative_to(BASE) else str(out)
    return dict(counts)


def main() -> None:
    uci_url_zip = RAW / 'phiusiil_original.zip'
    uci_sms_zip = RAW / 'sms_original.zip'
    ensure_zip(uci_url_zip, URL_DATASET)
    ensure_zip(uci_sms_zip, SMS_DATASET)
    report = {
        'source_url': URL_DATASET,
        'source_sms': SMS_DATASET,
        'seed_url_sample': 42,
        'url_sample_design': '3000 unique source observations in each class',
        'labels_url': {'0': 'phishing', '1': 'legitimate'},
        'labels_sms': {'ham': 'legitimate', 'spam': 'spam'},
        'note': 'SMS spam is not the same as phishing; keep predictions separate.',
        'phishing_url': clean_urls(uci_url_zip),
        'sms_message': clean_sms(uci_sms_zip),
    }
    (CLEAN / 'cleaning_report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print('\nSUCCESS: real original-source records cleaned; data saved to data/clean/')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, ValueError, OSError, zipfile.BadZipFile) as e:
        print(f'ERROR: {e}', file=sys.stderr)
        sys.exit(1)
