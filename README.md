# PhishShield+

**Spam Message and Phishing Website Detection Using Machine Learning** — CpE Elective 1 final project.

The dashboard uses two independent trained classifiers: an SMS spam classifier and a phishing URL classifier. The SMS Scanner classifies text and can note links without running the URL model. The Combined Scanner also analyzes recognized links. The models run on the Streamlit server without consulting external scanning services or visiting submitted URLs. If you use a hosted copy, your input is sent to that host.

## Run the prepared application

On this computer, double-click **run_phishshield.bat**, or run this from the project folder in the VS Code PowerShell terminal:

```powershell
.\.venv\Scripts\python -m streamlit run app.py
```

Open the Local URL printed in the terminal and leave the terminal running. Press Ctrl+C to stop. `python app.py` and VS Code's ordinary Run Python File also redirect to Streamlit using the project environment. A VS Code launch profile named **PhishShield+ (Streamlit)** is provided. If needed, choose **Python: Select Interpreter** and select `.venv\Scripts\python.exe`.

After training or updating this project, stop any old server and relaunch it. Model loading also watches both artifact files for changes and checks that they match.

## Installation and training

Python 3.14.0 was used for verification. Exact direct dependency versions are in requirements.txt, and the full environment is in requirements-lock.txt. From a fresh checkout:

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m src.train_sms_model
.\.venv\Scripts\python -m src.train_url_model
.\.venv\Scripts\python -m src.summarize_results
.\.venv\Scripts\python -m streamlit run app.py
```

If venv creation reports an ensurepip failure but `.venv\Scripts\python.exe` exists, use host pip to install into it:

```powershell
python -m pip --python .venv install pip
python -m pip --python .venv install -r requirements.txt
```

Training reads the existing cleaned CSVs. It never overwrites datasets or downloads replacement records. Do not rerun prepare_clean_datasets.py unless intentionally rebuilding the original datasets: that separate existing script writes their output files.

## Datasets and verified label meanings

| Dataset | Published records | Parsed source rows | Supplied cleaned CSV | Classes |
|---|---:|---:|---:|---|
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | 5,574 | 5,572 | 5,157 messages | 4,515 ham; 642 spam |
| [UCI PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) | 235,795 | 235,795 | 6,000 sampled URLs | 3,000 phishing; 3,000 legitimate |

**SMS: ham = legitimate, spam = spam. URLs: 0 = phishing, 1 = legitimate.** Threat-class metrics use spam for SMS and **0 for URLs**. Probability columns are found using `classes_`, including when class 0 is the threat.

Both CSVs have zero missing values and zero exact duplicate rows. The existing cleaning report describes removing 415 SMS duplicates, excluding a conflicting unique URL, filtering invalid URLs, and drawing 3,000 genuine URL observations per class with seed 42. No synthetic records were added. The archive's parsed SMS count differs from the published count by two; the difference is disclosed rather than filled with invented examples. The preserved preparation script uses Latin-1 decoding, which may leave encoding artifacts.

Training adds conservative normalized duplicate/conflict checks **in memory**. Two equivalent URLs are excluded, leaving 5,998 usable URLs. All 5,157 SMS observations remain usable. Dataset hashes and original CSV indices are retained in each evaluation JSON. No normalized key overlaps training, validation, and testing. URL duplicate comparison ignores scheme/fragment/default-port variants conservatively while retaining case-sensitive paths and queries; inference deduplication retains HTTP/HTTPS differences because scheme is a model feature.

## Instructor feedback: precision-oriented thresholds

The previous saved artifacts fitted 80% of the data, including the old validation rows. Using those same validation rows to choose their thresholds would be leakage. The updated training scripts therefore fit fresh candidate pipelines on the **60% training partition only** and keep validation separate throughout. Earlier artifacts and reports are preserved under `models/legacy_default/` and `results/legacy_default/`.

| Partition | SMS records | URL records |
|---|---:|---:|
| Training and final saved-model fit | 3,093 | 3,598 |
| Validation for algorithm/threshold selection | 1,032 | 1,200 |
| Held-out test | 1,032 | 1,200 |

Splits are stratified and reproducible with seed 42. The overall ratio is approximately **60/20/20**. Test sets contain 904 ham and 128 spam messages, and 600 phishing and 600 legitimate URLs.

For each candidate, the procedure is:

1. Fit the complete preprocessing/classifier pipeline on training only. SMS uses TF-IDF word unigrams/bigrams with whitespace/case normalization. SMS candidates are Multinomial Naive Bayes and Logistic Regression. URL candidates are Logistic Regression with StandardScaler and Random Forest.
2. Obtain validation threat probabilities using the explicit class mapping. These are uncalibrated estimates; no claim of probability calibration is made.
3. Search validation score boundaries. Require **at least 95% precision** and **at least 30 predicted positives**, then choose the threshold with highest recall. Ties favor higher precision. The support floor prevents one or two correct detections being marketed as reliable.
4. If no supported threshold meets the target, select the supported threshold with highest precision-weighted F0.5 and explicitly report failure to meet the target. If support is insufficient for any threshold, retain 0.5 and make no precision claim.
5. Compare candidates using validation only: prefer candidates meeting the target/support conditions, then maximize recall. If none qualify, use F0.5. Freeze the algorithm and threshold before evaluating test predictions.
6. Save the **same fitted training-only model**, without refitting on validation. Refitting would change the score distribution and invalidate the chosen threshold. Store a threshold in the gap between adjacent validation scores to avoid numerical boundary ties. Random Forest uses deterministic single-job probability aggregation.

**A target of 95% precision is not a score threshold of 0.95.** Precision is measured from labeled validation predictions. A low numerical score threshold can still yield high precision; model score scales differ.

## Actual measured results after the update

| Scanner | Selected model | Threshold | Validation precision | Validation recall | True threats / warnings |
|---|---|---:|---:|---:|---:|
| SMS | Logistic Regression | 0.542917326 | 97.58% | 93.80% | 121 / 124 |
| URL | Random Forest | 0.286456143 | 96.05% | 93.33% | 560 / 583 |

Both validation point estimates meet the target, but their descriptive Wilson 95% lower precision bounds are only **93.13%** and **94.15%** respectively. These are exploratory intervals following threshold selection, not independent statistical guarantees.

Test results below compare each selected policy against **0.5 on the same newly trained model**:

| Scanner | Decision threshold | Accuracy | Threat precision | Threat recall | Threat F1 | False alarms | Missed threats |
|---|---:|---:|---:|---:|---:|---:|---:|
| SMS | Default 0.5 | 98.06% | 90.91% | 93.75% | 92.31% | 12 | 8 |
| SMS | Selected 0.542917326 | 98.06% | 92.19% | 92.19% | 92.19% | 10 | 10 |
| URL | Default 0.5 | 95.08% | 96.72% | 93.33% | 95.00% | 19 | 40 |
| URL | Selected 0.286456143 | 94.58% | 94.36% | 94.83% | 94.60% | 34 | 31 |

The SMS threshold reduces false alarms but misses more spam. The URL default already exceeds the validation precision target, so the specified highest-recall rule selects a lower threshold. This finds more phishing URLs, at the cost of more false alarms. **Neither selected model achieves 95% precision on test data.** We report this honestly and do not change thresholds after seeing those results. Validation selection also keeps SMS Logistic Regression even though Naive Bayes happens to perform better on some final test metrics; selecting again using test results would bias the evaluation.

Selected SMS confusion matrix: `[[894, 10], [10, 118]]`, actual rows and predicted columns in `[ham, spam]` order. This means 10 legitimate messages were flagged and 10 spam messages were missed.

Selected URL confusion matrix: `[[569, 31], [34, 566]]`, actual rows and predicted columns in `[phishing=0, legitimate=1]` order. This means 31 phishing URLs were missed and 34 legitimate URLs were flagged.

See **[results/threshold_summary.md](results/threshold_summary.md)** for every candidate at both thresholds, supporting counts, and confusion matrices. JSON files contain complete classification reports, split indices and class distributions. CSV files provide validation/test comparisons. These current results supersede the older 80%-training reports, which remain archived.

The test partition is excluded from fitting and threshold selection in this workflow. It is the same historical holdout used in earlier project evaluations, so it is **not a new sealed external benchmark**. Related templates/domains can still cross splits. A future independent, chronological or domain-grouped evaluation would provide stronger evidence.

## Saved model and threshold files

Each scanner loads an inseparable pair:

- `models/sms_pipeline.joblib` and `models/sms_metadata.json`
- `models/url_pipeline.joblib` and `models/url_metadata.json`

Metadata stores the threshold, `>=` decision rule, positive/negative labels, class mapping, validation policy/support, test evaluation, dataset hash, and the paired model's SHA-256 hash. Missing, incompatible, or mismatched files produce an error instead of a silent default threshold. Only load trusted joblib files: they can execute code when deserialized. Retrain when changing scikit-learn versions, feature definitions, or preprocessing.

## Offline Filipino and Taglish SMS evaluation

Run this from the project root with a separate UTF-8 CSV of original, permitted messages:

```powershell
.\.venv\Scripts\python.exe -m src.evaluate_sms_local "C:\path\to\labeled_sms.csv"
```

Required columns are `message` and `label`. Use `ham` or `legitimate` for ordinary messages, including verified promos and reminders. Use `spam` or `scam` for confirmed spam or scams. Those values map to the model's existing `ham` and `spam` classes. The optional `language` column accepts `filipino`, `taglish`, or a blank. Use both classes and at most 5,000 original records. Quote CSV fields that contain commas or newlines.

Keep the input CSV outside the repository. Use records you have permission to evaluate and remove private details before sharing or committing anything. The command prints aggregate JSON without message text, individual scores, or row identifiers. It excludes normalized duplicates, conflicting labels, and overlaps with the available project SMS dataset, including its original test partition. The output says whether that reference file matches the saved model's dataset hash. Language-level error counts require at least 20 examples per class after exclusions. The current SMS scanner has no uncertainty band.

The repository has no independently labeled Filipino or Taglish evaluation set. Local-language performance is unverified. This command uses the saved model and threshold.

To compare character-level and combined word-and-character SMS candidates against the deployed model on the existing historical holdout, run:

```powershell
.\.venv\Scripts\python.exe -m src.evaluate_sms_upgrade
```

The comparison uses up to 5,000 original records. It leaves the historical test set intact and excludes matching message templates from the candidate's earlier splits. It chooses the candidate and its threshold using validation only, targeting at least the deployed model's validation precision and a 95% minimum. The report is written to `results/sms_upgrade_evaluation.json`. The command does not deploy a model or change the app's threshold.

## Automatic link extraction and URL features

**SMS Scanner** classifies the message only and can show the number of recognized links. **URL Scanner** analyzes a single address. **Combined Scanner** classifies the message and analyzes each recognized link. HTTP/HTTPS addresses, `www.` links and syntactically recognizable bare domains such as `example.com/path` are supported. A missing scheme is interpreted as HTTPS and disclosed.

Extraction preserves query strings and balanced parentheses/brackets, removes surrounding sentence punctuation conservatively, and deduplicates equivalent normalized links. It preserves valid trailing punctuation in a standalone URL so both scanners score the same address. An empty root path normalizes to `/`, the scheme and hostname use consistent case, and internationalized hostnames use IDNA. Unsupported schemes and malformed recognized links receive a validation error. If no link is found, SMS analysis still runs. Email addresses are excluded from link extraction.

The URL pipeline computes all 17 features from the URL string: URL/host/path/query lengths; dots, hyphens, digits, punctuation, @ signs, percent signs and slashes; digit ratio; approximate subdomain count; IP host, HTTPS, punycode and explicit-port flags. No features are filled with invented zeros because website content is unavailable. The subdomain count approximates labels beyond two and does not know public suffixes such as `co.uk`.

No website, DNS, WHOIS, reputation API, or redirect lookup is performed. Shortened URLs are classified as typed; their destinations are not resolved.

## Application behavior and history

The Overview explains the three-step workflow and links to **Know the Scams**, which covers seven common scam categories with fictional examples. **Safety and Reporting** gives practical steps and links to official Philippine agency guidance. Education is separate from model classifications. PhishShield+ has no agency affiliations and does not collect or file official reports.

The five essential features are SMS scanning, direct URL scanning, automatic message/link analysis, security reports, and session history. Home and About provide navigation and model results.

- Each SMS and URL receives its own actual model result. Spam does not imply phishing, and a ham-like SMS does not cancel a URL warning.
- Any URL above its phishing threshold produces a prominent phishing warning. An SMS-only warning is labeled spam without accusing its links of phishing.
- Scanner badges show the original binary model decision, with below-threshold results labeled **Legitimate** and history recording **No strong warning detected**. Failed analysis is explicitly incomplete. Predictions cannot guarantee safety.
- **How was this analyzed?** describes the saved TF-IDF and logistic-regression SMS pipeline or the URL random forest and its 17 lexical features. Results show the model’s estimated threat probability and saved decision threshold, observed indicators, and safety guidance. Message phrase matches are supplementary observations and can miss context, unfamiliar wording, and other languages.
- **Shortened Link Detected** uses exact parsed hostname matching against the list in `src/scan_assessment.py`, with case and trailing DNS dot normalized. It does not visit the submitted URL, follow redirects, resolve the host, or change the prediction.
- **Overall Safety Summary** appears before the two model analyses. It lists the SMS decision and counts legitimate, phishing, and unavailable URL predictions. Any flagged URL is named by position. Rule-based signs and recommendations come before expandable technical details. The summary uses no combined probability.
- The scanner forms include **Clear input**. On narrow screens, the navigation moves into **Menu**, and multi-column results stack.
- Session history keeps submitted messages and URLs with their individual predictions for the current session. Expand a scan to see its details. Clearing history or ending the session removes the session's entries.
- Both URL scanners distinguish malformed input from **Prediction unavailable** for a valid URL that could not be scored. The Combined Scanner displays SMS and URL predictions independently. If enabled for a validated model, **Uncertain** takes precedence when the score falls inside the inclusive review band around its threshold. No default URL review band is enabled with the current evidence.

Run the held-out URL comparison offline from the project root:

```powershell
.\.venv\Scripts\python.exe -m src.evaluate_url_upgrade
```

The command compares the deployed URL model with a candidate on the same domain-separated holdout, using 5,000 original labeled records for training, validation, and test combined. It writes the verdict matrices, rates, and review-band diagnostics to `results/url_upgrade_evaluation.json`. For the diagnostic scores and dataset coverage, see [URL audit](URL_AUDIT.md).
- See the [URL model audit](URL_AUDIT.md) for the Facebook and TikTok false positives, the domain-separated offline comparison on 5,000 originals, and why the deployed URL model was retained.
- User-entered URLs are rendered as escaped text/code rather than navigable links. Inputs are capped at 10,000 message characters and 4,096 URL characters, with server-side validation and friendly model-loading errors.

## Model performance and manual review

Open **About the Project → Model performance** for dataset and split counts, a comparison at each algorithm’s validation-selected threshold, and the selected model’s labeled confusion matrix. The saved evaluation details include a chart of false alarms and missed threats. The dashboard reads the existing evaluation JSON and checks the selected results, dataset hash, split counts, and threshold against model metadata. Missing or mismatched evidence displays **Evaluation data unavailable**. The historical holdout figures measure performance on that partition and are separate from the score on an individual scan.

Both saved pipelines support `predict_proba`. Their scores are uncalibrated, and the existing validation data was used to choose the model and binary decision thresholds. It does not establish an independently validated manual-review band. **Review Carefully** is therefore disabled by default. To enable it, define a review objective and validate a model-specific score band using separate representative labeled validation data or nested validation. Record baseline and post-routing precision and recall, coverage and review rate, and how reviewed cases are counted. Keep the historical test set out of band selection. Enter validated bands in `VALIDATED_REVIEW_BANDS` only after documenting that evidence. The notice is supplementary and leaves the class and score intact.

## Tests and verification

```powershell
.\.venv\Scripts\python -m pytest -q
```

For the optional type checker:

```powershell
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
.\.venv\Scripts\ty check app.py src
```

Tests verify URL extraction and validation, class mapping, threshold selection, artifact matching, split separation, held-out metric reproduction, and Streamlit forms and history. Enhancement regressions cover exact host matching, network-free URL analysis, observed message indicators, combined disagreement scenarios, missing reports, confusion-matrix labels, disabled review bands, and agreement with the original inference scores. Controlled outputs exercise the summary rules. Live scans use the saved trained pipelines.

In a spot check, the saved SMS model flagged the benign Taglish message `Kita tayo mamaya, text mo ako.` as spam (60.26%). The URL model flagged the reserved example addresses `https://example.com` and `http://example.org` (95.79% and 99.43%). These are illustrative false alarms from the existing models and are outside the reported historical holdout metrics.

## Demonstrate the instructor's requirements

1. Open About the Project and show the validation threshold and support counts. Explain that the SMS threshold is selected to reduce false alarms rather than blindly using 0.95. Show the default/selected evaluation table and acknowledge test precision below target.
2. Enter `Please review example.com, https://example.org and example.com.` in SMS Scanner and then in Combined Scanner. The SMS Scanner returns one message prediction and notes the two recognized links. The Combined Scanner returns one SMS result and two URL results after deduplication.
3. Try a message without links, a direct URL, and `Please inspect https://-bad.com and ftp://example.com`. Explain the difference between a model warning and a link that could not be analyzed.
4. Show the optional score/threshold details and session history, then clear history. Explain that a URL warning takes priority even if the SMS result is below its spam threshold. This behavior is also covered by controlled automated fixtures; no demo input is hardcoded to produce it.

## Limitations and safety

This is educational decision support, not a sole security control. The SMS model detects spam, not phishing messages specifically. The URL model cannot inspect webpage content, redirects, compromised pages, reputation or ownership. HTTPS alone does not establish trust. False positives and false negatives remain, including confidently wrong predictions.

Dataset bias remains: all legitimate sampled URLs use HTTPS and empty source paths. Root-path normalization removes an artificial trailing-slash distinction, but source formatting, related domains/templates, English-only SMS, small samples, encoding artifacts and evolving attacks limit generalization. Probabilities are uncalibrated, and the balanced URL sample does not represent real-world prevalence.

The extractor recognizes syntax without checking a public-suffix registry or DNS. File-like names may resemble domains; ambiguous trailing punctuation can require a direct URL scan. Obfuscated/defanged links (`hxxp`, `[.]`), whitespace-split addresses, hidden HTML/Markdown targets and some malformed bare links are not reliably recognized. A no-link outcome is not a finding of safety. No redirects are followed.

Verify unexpected requests through a known channel, use official apps or known addresses, and never disclose passwords or one-time codes. The server binds to localhost by default. A public deployment needs a separate access, authentication, logging and privacy review.

## Project structure and AI assistance

`app.py` contains the Streamlit dashboard. `src/training.py` handles shared splitting/evaluation; the two train modules define candidate algorithms. `src/thresholds.py` implements validation-only threshold selection and class-probability mapping. `src/url_features.py` handles offline normalization/extraction/features. `src/inference.py` loads artifact pairs and coordinates independent scans. `src/summarize_results.py` produces defense tables from measured reports. Tests, models, results and the original datasets remain in their existing folders.

OpenAI Codex assisted with implementation, documentation and verification. Dataset records come from the supplied UCI sources, and metrics are computed by scikit-learn rather than invented. Review the code and disclose AI assistance according to course rules. The student should be able to explain TF-IDF, class imbalance, the train/validation/test distinction, precision versus recall, and why no-warning results are not safety guarantees.

The Git ignore file excludes virtual environments, archives, caches, secrets, logs and private scan exports. Dataset redistribution terms and source attribution should be reviewed before GitHub publication. This work does not create or publish a remote repository.
