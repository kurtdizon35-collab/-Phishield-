# PhishShield+ URL Model Audit

## Domain-separated follow-up

The deployed classifier and its 28.6456% threshold were retained. Both scanners now use the same score and threshold without homepage or video exceptions. This also means that previously exempt homepages can receive a warning from the deployed model. Use the findings below to distinguish a parsing fix from a model improvement.

The Combined Scanner previously truncated some bare addresses before scoring. An encoded internationalized top-level domain could stop at `.xn`, and a trailing hostname dot before a path could drop the path and query. Bare IP literals could be missed, and a malformed port could be silently dropped. Extraction now passes those addresses to the same URL validation and prediction path as URL Scanner.

### Diagnosis and code fixes

1. The URL Scanner sends the submitted string to shared inference. The Combined Scanner extracts and deduplicates links, validates them, and calls the same inference function. Validation fills in HTTPS for bare addresses, normalizes hostname case and IDNA, adds a root slash, and preserves path and query case. Parsing now detects an explicit scheme only at the beginning, so a bare URL containing an absolute URL in a query value can be scanned.
2. Training and live inference use the same `URLFeatures` transformer, and both normalize through `validate_url`. The deployed Random Forest has `classes_ = [0, 1]`, with 0 meaning phishing and 1 meaning legitimate. Shared inference selects column 0 by label and flags scores greater than or equal to the metadata threshold. The raw scores for bare Facebook and TikTok were both 95.79%. The earlier homepage exception suppressed the Facebook root verdict. Facebook Help scored 87.26%, and TikTok Discover scored 78.51%.
3. The app displays **Potential Phishing** when that threshold check sets the threat flag. HTTP, shorteners, ports, and other indicators provide separate context. The user-information indicator now checks the authority, so an ordinary `@` in a path does not trigger it. Invalid or unavailable scans display an error or an unavailable result. The Combined Scanner keeps its SMS and URL verdicts on separate lines.
4. Dataset construction explains the score pattern. All 134,850 legitimate records in the source archive were HTTPS homepages with no query strings. The prior training sample had no legitimate HTTPS homepage with zero estimated subdomains. Ordinary paths and query strings appeared only on the phishing side of the source. A URL-only model can learn these collection patterns instead of meaningful distinctions.

### Reproducible comparison

Run `.\.venv\Scripts\python.exe -m src.evaluate_url_upgrade` from the project root. This reads the local archive and writes `results/url_upgrade_evaluation.json` with source row IDs, thresholds, metrics, per-reference outcomes, and preprocessing parity checks. No URLs are visited.

The comparison used 5,000 original PhiUSIIL records, balanced by label, with 3,000 for fit, 1,000 for validation, and 1,000 for test. The original archive had 2,898 repeated canonical rows and 43 canonical keys with conflicting labels. Repeated rows were deduplicated and conflicting keys excluded. A stable hash of the last two hostname labels assigned groups to partitions, with IPs grouped by address. This deliberately merges some unrelated domains under suffixes such as `co.uk`. There were zero canonical URL and domain-group overlaps across partitions. Validation and test also excluded every group in the prior 6,000-record clean sample, making them unseen by the deployed baseline. Official-link regression domains were excluded from all three partitions.

Candidate thresholds minimized false positives on validation while retaining at least 90% of baseline validation recall. The full-URL and retuned controls can still exploit the source's HTTPS and path imbalance. The destination-only models were tested to see whether removing those inputs and the conventional `www.` prefix would address that shortcut. The Random Forest was the better of the two destination-only candidates on validation and was frozen before scoring the holdout.

| Validation model | Legitimate false-positive rate | Phishing recall |
|---|---:|---:|
| Deployed Random Forest | 4.8% | 98.0% |
| Deployed Random Forest, retuned | 0.2% | 93.4% |
| Retrained full URL Random Forest | 0.2% | 91.6% |
| Destination Random Forest | 87.2% | 92.2% |
| Destination Logistic Regression | 92.0% | 91.2% |

| Holdout classifier | Matrix, actual rows and predicted columns in [phishing, legitimate] order | Legitimate false-positive rate | Phishing recall |
|---|---|---:|---:|
| Deployed baseline | `[[494, 6], [24, 476]]` | 4.8% | 98.8% |
| Proposed destination Random Forest | `[[456, 44], [412, 88]]` | 82.4% | 91.2% |

The candidate added 388 false alarms and missed 38 more phishing URLs in the holdout. The full-URL controls lowered validation false positives at the cost of recall on a set whose legitimate URLs are all homepages. That result cannot establish a fix for legitimate paths and queries. The benchmark was balanced and does not measure everyday warning precision.

Before and after the extraction fix, the deployed model flagged 24 of 500 legitimate holdout URLs and 494 of 500 phishing holdout URLs. Both runs had zero uncertain or unavailable results. The updated check found identical feature vectors for raw holdout records and their scan-time normalized forms. URL Scanner and Combined Scanner agreed on the normalized inputs for all 1,000 records, including a second pass with the explicit HTTPS prefixes removed. The extraction fixes are covered separately by regression tests because the holdout did not contain inputs that reproduced them.

Both holdout configurations had a 0% uncertain-result rate and zero uncertain phishing cases. The exploratory candidate review band ran from 23.88% to 27.88%, inclusive, centered on its 25.88% threshold. On validation it sent 209 of 1,000 URLs to review, including 87 phishing URLs, and reduced explicit phishing recall to 80.6%. It failed the 88.2% validation recall floor. The deployed threshold stays at 28.6456% with no default review band.

The separate offline reference set covers social media, school, government, news, shop, and reference URLs, including paths and query strings. It is a hand-selected smoke check with known official addresses, without live verification. Both models still flagged the four Facebook and TikTok references. The raw baseline also flagged paths such as Harvard admissions and BBC news. The candidate cleared some reference paths but introduced a warning on Amazon's homepage. A release needs independently labeled ordinary deep links across those categories and contemporaneous phishing with comparable URL shapes, collected across multiple sources and evaluated on unseen domains.

The current model, matching metadata, and historical evaluation are also copied to `backups/url-before-domain-split/` for rollback. They can be restored together to the corresponding `models/` and `results/` folders with the app stopped.

## Earlier diagnostic

Run the fixed diagnostic set against the saved model from the project root:

```powershell
.\.venv\Scripts\python.exe -m src.audit_url_model
```

The audit reads local artifacts and evaluates strings only. It does not visit URLs, follow redirects, or query DNS. It leaves the model, thresholds, and datasets untouched.

## Reproduced Scores and Feature Checks

- `facebook.com` scores **95.79%** under default HTTPS and **99.43%** under explicit HTTP.
- `chocolate.com` scores **95.39%** under default HTTPS and **99.43%** under explicit HTTP. Current site ownership and content for this input were not independently verified. It was excluded from the labeled set.
- UCI PhiUSIIL defines **0 as phishing** and **1 as legitimate**. The saved Random Forest has `classes_ = [0, 1]`. Inference finds the phishing column by class label and reproduces the saved pipeline’s column-0 output.
- The saved `URLFeatures` transformer uses the same 17 lexical features in the same order as the configured model and shared extractor. Both submitted hostnames become HTTPS root addresses when no scheme is supplied. Explicit HTTP is preserved. The feature extractor uses address structure and does not encode domain identity or reputation.
- In the recorded training partition, all **41** HTTPS root addresses with zero estimated subdomains were labeled phishing. The Facebook and Chocolate input vectors exactly match two and one phishing training examples respectively, with zero legitimate matches. This is direct evidence of a training coverage gap for these inputs. It does not establish how much each feature contributed to an individual forest prediction.
- The saved pipeline has no probability calibration stage. A reported score is an uncalibrated model estimate. Both inputs would be flagged at 0.50 as well as at the deployed threshold.

## Fixed Offline Diagnostic Set

The benign references are reserved example domains and published official resources from IANA, IC3, BSP, NTC, and UCI. The phishing references are the first eight entries visible in the OpenPhish Community Feed snapshot reviewed on 19 November 2026 Singapore time. The input strings are fixed in the audit script, with the feed entries defanged in source. Neither cohort had an exact URL or hostname match in the recorded training partition.

| Reference label | Count | Flagged at 28.65% | Flagged at 50% |
|---|---:|---:|---:|
| Benign reference | 8 | 8 | 7 |
| OpenPhish-listed | 8 | 7 | 7 |

This is a small diagnostic set. It includes related reserved domains and a single feed snapshot. The feed provides independent labels, but individual entries were not visited or independently adjudicated. It cannot estimate the population false-positive rate, current website status, or performance on Philippine traffic.

Source references: [UCI PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), [IANA special-use domain registry](https://www.iana.org/assignments/special-use-domain-names), [IC3](https://www.ic3.gov/), [IANA example domains](https://www.iana.org/help/example-domains), [BSP](https://www.bsp.gov.ph/Pages/InclusiveFinance/PYMContacts.aspx), [NTC](https://region7.ntc.gov.ph/faqs/), [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection), and [OpenPhish Community Feed information](https://openphish.com/phishing_feeds.html).

## Saved Evaluation

Matrices use rows = actual, columns = predicted, class order = phishing, legitimate.

| Partition and threshold | Matrix | Legitimate incorrectly flagged | Phishing caught | Warning precision |
|---|---|---:|---:|---:|
| Validation at 28.6456% | `[[560, 40], [23, 577]]` | 23/600 (3.83%) | 560/600 (93.33%) | 560/583 (96.05%) |
| Historical holdout at 28.6456% | `[[569, 31], [34, 566]]` | 34/600 (5.67%) | 569/600 (94.83%) | 569/603 (94.36%) |
| Historical holdout at 50% | `[[560, 40], [19, 581]]` | 19/600 (3.17%) | 560/600 (93.33%) | 560/579 (96.72%) |

The frozen validation rule maximized recall while requiring at least 95% validation precision and at least 30 predicted positives. Against the historical holdout, the resulting threshold caught nine more phishing URLs than 0.50 and generated 15 more false alarms. Changing the threshold to 0.50 would not resolve either reported high-score example. The historical holdout was used previously in project development and is not a sealed external benchmark.

## Recommended Next Training Steps

1. Collect independently labeled legitimate root URLs, ordinary deep links, and regional websites alongside diverse, contemporaneous phishing examples. Check balance by URL shape, source, date, and domain.
2. Keep related domains and campaigns together in splits, then reserve a later, untouched test set. Evaluate false-positive rates by URL shape and precision at realistic phishing prevalence.
3. Train and compare a separate candidate after approval. Evaluate calibration on independent validation data using reliability plots and Brier scores. Select a decision threshold on validation and publish any trade-offs before replacing the deployed model. Keep domain allowlists out of the classifier.
