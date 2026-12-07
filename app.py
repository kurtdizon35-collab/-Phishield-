"""Run from the project root: python -m streamlit run app.py."""
import subprocess
import sys
import threading
from pathlib import Path

# VS Code's Run Python File executes on the main thread. Streamlit and AppTest
# execute this page on a script-runner thread. Redirect ordinary Python launches
# before importing dependencies or calling any Streamlit widgets.
if __name__ == '__main__' and threading.current_thread() is threading.main_thread():
    project_root = Path(__file__).resolve().parent
    project_python = project_root / '.venv' / 'Scripts' / 'python.exe'
    interpreter = str(project_python) if project_python.exists() else sys.executable
    print('Starting PhishShield+ with Streamlit. Open the Local URL below.', flush=True)
    try:
        raise SystemExit(subprocess.call(
            [interpreter, '-m', 'streamlit', 'run', str(Path(__file__).resolve()), *sys.argv[1:]],
            cwd=project_root,
        ))
    except KeyboardInterrupt:
        raise SystemExit(130)

import json
import logging
from base64 import b64encode
from datetime import datetime
from html import escape
import streamlit as st

from src.inference import (
    history_row, load_detector, scan, scan_message, scan_url,
)
from src.model_performance import show_performance
from src.scam_awareness import show_reporting_guide, show_scam_topics
from src.scan_assessment import (
    SHORTENER_ADVICE, combined_assessment, is_shortened_url, message_indicators,
    requires_review, url_characteristic_rows,
)
from src.url_features import extract_link_candidates

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title='PhishShield+', layout='wide', initial_sidebar_state='expanded')


@st.cache_resource
def cached_detector(kind, file_versions):
    return load_detector(kind)


def get_detector(kind):
    # Invalidate both model and policy together after training, including on a
    # running dashboard. A mismatched pair is rejected by load_detector.
    versions = tuple((ROOT/'models'/f'{kind}_{suffix}').stat().st_mtime_ns
                     for suffix in ('pipeline.joblib', 'metadata.json'))
    return cached_detector(kind, versions)


def analyze_sms(text):
    try:
        model, metadata = get_detector('sms')
        return scan(model, text, 'sms', metadata)
    except ValueError as exc:
        st.error(str(exc))
    except (FileNotFoundError, ModuleNotFoundError, ImportError):
        st.error('Model unavailable. Train the models using the README commands and restart the app in the project environment.')
    except Exception:
        # Do not log submitted messages, URLs, or exception strings containing them.
        logging.error('Model analysis failed; check model artifacts and dependency versions.')
        st.error('Analysis could not complete. Check your model files and Python environment, then try again.')
    return None




PAGE_GROUPS = (
    ('Home', ('Home',)),
    ('Scanners', ('Combined Scanner', 'SMS Scanner', 'URL Scanner')),
    ('Activity', ('Scan History',)),
    ('Resources', ('Know the Scams', 'Safety and Reporting', 'About the Project')),
)
PAGES = tuple(page for _, pages in PAGE_GROUPS for page in pages)
SCANNERS = {
    'SMS Scanner': ('Check an SMS for language patterns associated with spam.', 'Analyze message'),
    'URL Scanner': ('Check the structure of a website address before opening it.', 'Analyze URL'),
    'Combined Scanner': ('Check the message and its extracted links with two independent models.',
                         'Analyze message and links'),
}

CAPABILITIES = (
    ('Read between the texts', 'Spot spam patterns in an SMS, from prize claims to urgent requests.',
     'M20 15a2 2 0 0 1-2 2H8l-4 3V6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2z M8 9h8 M8 12h5'),
    ('Follow the clues', 'Check a URL for phishing signals without opening the site.',
     'M10 13a4 4 0 0 0 6 0l3-3a4 4 0 0 0-6-6l-1 1 M14 11a4 4 0 0 0-6 0l-3 3a4 4 0 0 0 6 6l1-1'),
    ('Check the whole catch', 'Paste the whole message to check its wording and each detected link.',
     'M12 22s7-3 7-10V6l-7-3-7 3v6c0 7 7 10 7 10z M9 12l2 2 4-4'),
)


def page_label(page):
    return 'Overview' if page == 'Home' else page


def artwork(filename, css_class):
    encoded = b64encode((ROOT / 'assets' / filename).read_bytes()).decode('ascii')
    return f'<img class="{css_class}" src="data:image/svg+xml;base64,{encoded}" alt="">'


def capability_icon(path):
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="22" height="22">'
        f'<path d="{path}" fill="none" stroke="#25344F" stroke-width="1.6" '
        'stroke-linecap="round" stroke-linejoin="round"/></svg>'
    )
    encoded = b64encode(svg.encode('ascii')).decode('ascii')
    return f'<img class="ps-capability-icon" src="data:image/svg+xml;base64,{encoded}" alt="">'


def select_page(page):
    st.session_state.navigation = page
    st.session_state.mobile_navigation = page


def select_desktop_page():
    st.session_state.mobile_navigation = st.session_state.navigation


def select_mobile_page():
    st.session_state.navigation = st.session_state.mobile_navigation


def page_heading(kicker, title, description, *, scanner=False):
    style = 'ps-page-heading ps-scan-page' if scanner else 'ps-page-heading'
    eyebrow = f'<div class="ps-kicker">{kicker}</div>' if kicker else ''
    st.html(
        f'<header class="{style}">{eyebrow}'
        f'<h1>{title}</h1><p>{description}</p></header>'
    )


def callout(title, description, tone='caution'):
    st.html(
        f'<aside class="ps-callout ps-{tone}"><strong>{escape(title)}</strong>'
        f'<p>{escape(description)}</p></aside>'
    )


def information_card(kicker, title, description):
    label = f'<div class="ps-kicker">{kicker}</div>' if kicker else ''
    st.html(
        f'<section class="ps-card ps-information">{label}'
        f'<h2>{title}</h2><p>{description}</p></section>'
    )


def selected_algorithm(kind):
    """Read the configured algorithm without loading or running the model."""
    try:
        return json.loads((ROOT / 'models' / f'{kind}_metadata.json').read_text(encoding='utf-8'))['selected_model']
    except (OSError, ValueError, KeyError, TypeError):
        return 'Configuration unavailable'


def submitted_input(text, *, label='Submitted Message'):
    content = f'<p>{escape(text)}</p>'
    if len(text) > 420:
        preview = escape(text[:300].rstrip())
        content = f'<details><summary>{preview}… <span>Show full input</span></summary>{content}</details>'
    st.html(f'<div class="ps-submission"><strong>{label}</strong>{content}</div>')


def render_classification(result, label, *, include_address=False):
    sms = result['input_type'] == 'SMS'
    threat = result['threat']
    target = 'Spam' if sms else 'Phishing'
    title = f'Potential {target}' if threat else f'Not Classified as {target}'
    if threat:
        explanation = ('The message text resembles examples of spam.' if sms
                       else 'The address resembles URLs the model learned to flag for phishing.')
    else:
        explanation = ('The model did not find a strong spam signal in the message.' if sms
                       else 'The model did not find a strong phishing signal in the address.')
    badge = 'Flagged' if threat else 'No model warning'
    if result['prediction'] == 'Uncertain':
        title, badge = 'Uncertain', 'Review needed'
        explanation = 'The score falls within the review band around the warning threshold.'
    address = ''
    if include_address and not sms:
        address = f'<p class="ps-address">{escape(result["normalized_url"])}</p>'
    tone = 'danger' if threat else 'neutral'
    st.html(
        f'<section class="ps-verdict ps-{tone}" aria-label="{result["input_type"]} model result">'
        f'<span class="ps-badge">{label} · {badge}</span>'
        f'<h3>{title}</h3><p>{explanation}</p>{address}</section>'
    )


def indicator_markup(signs):
    if len(signs) == 1:
        return f'<p>{escape(signs[0])}</p>'
    return '<ul>' + ''.join(f'<li>{escape(sign)}</li>' for sign in signs) + '</ul>'


def render_report_guidance(reports, *, combined_advice=None, recognized_links=0):
    st.html('<h2 class="ps-report-heading">What Stood Out</h2>')
    recommendations = []
    for result, label, observed in reports:
        sms = result['input_type'] == 'SMS'
        shortened = is_shortened_url(result['normalized_url'])
        signs = [*result['indicators'], *observed]
        if shortened:
            signs.append('Shortened Link Detected. The final destination is hidden.')
        if signs:
            findings = indicator_markup(signs)
        else:
            findings = '<p>No indicators matched. The model prediction and the warning rules are independent.</p>'
        if sms and recognized_links and combined_advice is None:
            findings += f'<p>Links detected: {recognized_links}. Use Combined Scanner to check them separately.</p>'
        heading = f'<strong>{label}</strong>' if combined_advice is not None else ''
        st.html(f'<div class="ps-findings">{heading}{findings}</div>')
        if combined_advice is None:
            if not sms and (result['threat'] or shortened):
                recommendations.append('Avoid opening the link. Go directly to the official site.')
            elif sms and (result['threat'] or signs):
                recommendations.append('Avoid replying or sharing passwords, PINs, or one-time codes (OTPs).')
        probability = result['threat_probability']
        kind = 'sms' if sms else 'url'
        if probability is not None and requires_review(kind, probability):
            st.caption(f'{label}: The model estimate is uncertain under the configured review criteria.')
            recommendations.append('Verify the input with a trusted source before taking action.')
    if combined_advice:
        recommendations.insert(0, combined_advice)
        if any(result['input_type']=='SMS' and (result['threat'] or observed)
               for result, _, observed in reports):
            recommendations.append('Keep passwords, PINs, and one-time codes (OTPs) private.')
    if not recommendations:
        recommendations.append('Verify unexpected requests in the official app or through a contact you already trust.')
    steps = ''.join(f'<li>{escape(action)}</li>' for action in dict.fromkeys(recommendations))
    st.html(f'<aside class="ps-next"><h2 class="ps-report-heading">What To Do Next</h2><ul>{steps}</ul></aside>')


def render_model_details(reports):
    with st.expander('View Model and Technical Details'):
        for result, label, _ in reports:
            sms = result['input_type'] == 'SMS'
            kind = 'sms' if sms else 'url'
            probability = result['threat_probability']
            st.markdown(f'#### {label}')
            st.write(f'Selected algorithm: {selected_algorithm(kind)}')
            if probability is not None:
                target = 'spam' if sms else 'phishing'
                st.markdown(f'**Estimated {target} probability:** {probability:.1%}')
                st.caption(f'Warning threshold: {result["threshold"]:.2%}. This model estimate is uncalibrated and is not a guarantee of safety or danger.')
            else:
                st.caption('This model did not provide a probability estimate.')
            if sms:
                st.write('The SMS pipeline uses TF-IDF to represent terms and short phrases. It can miss scams or flag legitimate messages, especially when the language differs from the training data.')
            else:
                st.write('The URL pipeline scores structural features available from the address. It does not open the site or inspect its contents. HTTPS describes encryption and cannot establish that a site is safe.')
                st.html(f'<p class="ps-address"><strong>Normalized URL:</strong> {escape(result["normalized_url"])}</p>')
                rows = ''.join(
                    f'<tr><th scope="row">{name}</th><td>{escape(str(value))}</td></tr>'
                    for name, value in url_characteristic_rows(result['normalized_url']).items()
                )
                st.html(
                    '<table class="ps-url-rows" aria-label="URL characteristics">'
                    '<thead><tr><th scope="col">Characteristic</th><th scope="col">Value</th></tr></thead>'
                    f'<tbody>{rows}</tbody></table>'
                    '<p class="ps-small">URL length includes a root slash when the address has no path. '
                    'When no scheme is supplied, the app assumes HTTPS.</p>'
                )


def show_report(result, submitted, *, recognized_links=0, observed=()):
    sms = result['input_type'] == 'SMS'
    label = 'SMS' if sms else 'URL'
    reports = [(result, label, observed)]
    submitted_input(submitted if sms else result['normalized_url'], label='Submitted Message' if sms else 'Submitted URL')
    render_classification(result, label)
    render_report_guidance(reports, recognized_links=recognized_links)
    render_model_details(reports)


def record_result(result=None, *, submitted, url=None, error=None, unavailable=False):
    row = history_row(result, url=url, error=error, unavailable=unavailable)
    row['submitted_input'] = submitted
    st.session_state.history.append(row)


def render_url_error(link, label):
    if link['normalized_url'] is None:
        st.error(f'{label} validation: {link["error"]}')
        return
    st.error(f'{label}: {link["error"]}')
    if link['indicators']:
        st.html(indicator_markup(link['indicators']))
    if is_shortened_url(link['normalized_url']):
        st.caption(f'{label}: {SHORTENER_ADVICE}')


def show_combined_analysis(value):
    try:
        with st.spinner('Analyzing input…'):
            analysis = scan_message(value, get_detector)
    except ValueError as exc:
        st.error(str(exc))
        return

    sms_skipped = analysis['sms_skipped']
    observed = [] if sms_skipped else message_indicators(value, analysis['urls'])
    sms_verdict, url_verdict, advice = combined_assessment(
        analysis['sms'], analysis['urls'], observed, sms_skipped=sms_skipped,
    )
    outcome = analysis['summary']
    link_rows = [history_row(link['result'], url=link['input'], error=link['error'],
                             unavailable=bool(link['error'] and link['normalized_url']))
                 for link in analysis['urls']]
    details = link_rows if sms_skipped else [
        history_row(analysis['sms'], error=analysis['sms_error'], input_type='SMS'), *link_rows,
    ]
    st.session_state.history.append({
        'time': details[0]['time'], 'scan_type': 'Combined', 'prediction': outcome['message'],
        'level': outcome['level'], 'incomplete': outcome['incomplete'], 'sms_verdict': sms_verdict,
        'urls_analyzed': sum(link['result'] is not None for link in analysis['urls']),
        'urls_extracted': len(analysis['urls']), 'submitted_input': value,
        'details': details,
    })
    st.html('<h2 class="ps-report-heading">Scan Results</h2>')
    if sms_skipped:
        normalized = '\n'.join(link['normalized_url'] or link['input'] for link in analysis['urls'])
        submitted_input(normalized, label='Submitted URLs' if len(analysis['urls']) > 1 else 'Submitted URL')
    else:
        submitted_input(value.strip())
    st.html(
        f'<aside class="ps-overall ps-summary ps-{"danger" if outcome["level"] in ("spam", "phishing") else "neutral"}">'
        '<h2 class="ps-report-heading">Overall Safety Summary</h2>'
        f'<p><strong>SMS prediction:</strong> {escape(sms_verdict)}<br>'
        f'<strong>URL prediction:</strong> {escape(url_verdict)}</p></aside>'
    )
    if sms_skipped:
        st.info('URL-only input. SMS analysis was skipped because there was no message text.')

    reports = []
    sms_panel = url_panel = st.container(gap='small')
    if not sms_skipped and analysis['urls']:
        sms_panel, url_panel = st.columns(2, gap='medium')
    if not sms_skipped:
        with sms_panel:
            if analysis['sms_error']:
                st.error(analysis['sms_error'])
                if observed:
                    st.html(indicator_markup(observed))
            else:
                reports.append((analysis['sms'], 'SMS', observed))
                render_classification(analysis['sms'], 'SMS')
    with url_panel:
        for index, link in enumerate(analysis['urls'], start=1):
            label = f'Link {index}' if len(analysis['urls']) > 1 else 'URL'
            if link['error']:
                st.html(f'<p class="ps-address"><strong>{label}:</strong> {escape(link["input"])}</p>')
                render_url_error(link, label)
            else:
                reports.append((link['result'], label, []))
                render_classification(link['result'], label, include_address=len(analysis['urls']) > 1 or not sms_skipped)

    if reports:
        render_report_guidance(reports, combined_advice=advice)
        render_model_details(reports)
    else:
        st.subheader('What To Do Next', anchor=False)
        st.write(advice)


def history_detail(row, *, include_url=False):
    parts = [escape(row['url'])] if include_url and row['url'] else []
    if row['error']:
        parts.append(escape(row['error']))
    if row['threat_probability'] is not None:
        parts.append(f'Model estimate {row["threat_probability"]:.1%} · Threshold {row["threshold"]:.2%}')
    return '<br>'.join(parts)


def render_history(rows):
    entries = []
    for row in reversed(rows):
        timestamp = datetime.fromisoformat(row['time'])
        prediction = row['prediction']
        saved = row.get('submitted_input', row.get('url') or None)
        compact = ' '.join(saved.split()) if saved else ''
        preview = compact[:100].rstrip() + ('…' if len(compact) > 100 else '')
        if not preview:
            preview = 'Original input unavailable' if saved is None else 'No input submitted'
        original = (f'<p class="ps-history-input"><strong>Submitted input</strong><br>{escape(saved)}</p>'
                    if saved and saved != preview else '')
        if 'details' in row:
            scan_type = 'Combined Scan'
            status = {'spam': 'Spam warning', 'phishing': 'Phishing warning'}.get(row['level'], 'No warning')
            if row['incomplete']:
                status = 'Incomplete' if status == 'No warning' else f'{status} · Incomplete'
            items = row['details']
            technical = technical_history_rows(items, preview, status)
            if row['sms_verdict'] == 'Skipped (URL-only input)':
                technical += '<p>SMS: Skipped (URL-only input)</p>'
        else:
            scan_type = row.get('scan_type', row['input_type'])
            if scan_type == 'Combined':
                scan_type = f'Combined · {row["input_type"]}'
            status = ('Invalid URL' if row['error'] and prediction == 'Not analyzed' else
                      'No warning' if prediction == 'No strong warning detected' else prediction)
            technical = history_detail(row)
        detail = (f'<details class="ps-history-expand"><summary>View Details</summary>{original}{technical}</details>'
                  if original or technical else '')
        tone = 'neutral' if status == 'No warning' else 'danger'
        entries.append(f"""
            <li class="ps-activity-row">
                <div>
                    <p class="ps-history-input"><strong>{escape(preview)}</strong></p>
                    <div class="ps-activity-meta">{escape(scan_type)} ·
                        <time datetime="{escape(row['time'], quote=True)}">{timestamp:%d %b %Y · %H:%M}</time></div>
                </div>
                <span class="ps-{tone}"><span class="ps-badge">{escape(status)}</span></span>
                {detail}
            </li>
        """)
    st.html(
        f'<ul class="ps-activity" role="list" aria-label="Session scans">{"".join(entries)}</ul>'
    )


def technical_history_rows(items, preview, status):
    if len(items) == 1 and items[0]['url'] == preview and items[0]['prediction'] == status:
        return history_detail(items[0])
    entries = []
    for item in items:
        detail = history_detail(item, include_url=item['url'] != preview)
        entries.append(f'<li><strong>{escape(item["input_type"])} · {escape(item["prediction"])}</strong>'
                       f'{"<br>" + detail if detail else ""}</li>')
    return f'<ul>{"".join(entries)}</ul>'


st.session_state.setdefault('history', [])
st.session_state.setdefault('mobile_navigation', st.session_state.get('navigation', 'Combined Scanner'))
st.html(ROOT / 'assets' / 'phishshield.css')
brand = f'<div class="ps-brand">{artwork("phishshield-mark.svg", "ps-mark")}PhishShield+</div>'
with st.sidebar:
    st.html(brand)
    page = st.radio('Workspace navigation: Home, Scanners, Activity, and Resources', PAGES,
                    index=PAGES.index('Combined Scanner'),
                    format_func=page_label, key='navigation',
                    on_change=select_desktop_page,
                    label_visibility='collapsed', width='stretch')
    st.html('<div class="ps-local"><strong>Quick guide</strong><p>Scan a message, a link, or both. Combined Scanner checks each separately. Treat results as guidance and verify unexpected requests through a trusted source.</p></div>')

with st.container(key='mobile_header', horizontal=True, horizontal_alignment='distribute',
                  vertical_alignment='center', gap='small'):
    st.html(brand, width='content')
    with st.popover('Menu', icon=None, key='mobile_menu'):
        st.radio('Mobile workspace navigation: Home, Scanners, Activity, and Resources', PAGES, index=None,
                 format_func=page_label, key='mobile_navigation',
                 on_change=select_mobile_page, label_visibility='collapsed')

st.html(f'<div class="ps-breadcrumb"><span class="ps-kicker">Workspace</span>'
        f'<span aria-hidden="true">/</span>{page_label(page)}</div>')

if page == 'Home':
    with st.container(key='home_hero'):
        copy, illustration = st.columns([1.25, 1], gap='large', vertical_alignment='center')
        with copy:
            st.html("""
                <header class="ps-hero-copy">
                    <h1>Smells phishy?<br>Trust your nose.</h1>
                    <p>Paste a suspicious text or link and see what stands out before you click or reply.</p>
                </header>
            """)
            st.button('Open Combined Scanner', type='primary', key='home_scan',
                      on_click=select_page, args=('Combined Scanner',))
        with illustration:
            st.html(artwork('phishing-interception.svg', 'ps-interception'))
    st.header('What looks off?', anchor=False)
    cards = ''.join(
        f'<article class="ps-card ps-capability">'
        f'{capability_icon(icon)}'
        f'<h3>{title}</h3><p>{description}</p></article>'
        for title, description, icon in CAPABILITIES
    )
    st.html(f'<div class="ps-capabilities">{cards}</div>')
    with st.container(key='scam_preview', gap='small'):
        st.header('Know the bait', anchor=False)
        st.write('Fake bank alerts, surprise delivery fees, and requests for one-time codes. See how they try to reel you in.')
        st.button('Explore Scam Examples', key='explore_scams', on_click=select_page, args=('Know the Scams',))

elif page in SCANNERS:
    description, action = SCANNERS[page]
    page_heading('', page, description, scanner=True)
    is_url = page == 'URL Scanner'
    combined = page == 'Combined Scanner'
    input_key = 'url_input' if is_url else 'combined_message_input' if combined else 'sms_message_input'
    # Form edits are only sent on form submission. Message drafts must also
    # reach session state when navigation triggers a rerun.
    panel = st.form('scanner', enter_to_submit=False) if is_url else st.container(key='message_scanner')
    action_button = st.form_submit_button if is_url else st.button
    with panel:
        if is_url:
            value = st.text_input('Website URL', key='url_input', max_chars=4096, placeholder='https://example.com/path')
            st.caption('Remove private details from the address. PhishShield+ never opens submitted links.')
        else:
            value = st.text_area('Message text', key=input_key, max_chars=10000, height=156 if combined else 124,
                                 on_change='ignore', persist_state='session',
                                 placeholder='Paste the message you want to check.')
            st.caption('Remove private information, including passwords and verification codes, before submitting.')
        st.caption('Session history keeps submitted messages and URLs. Use Clear history to remove the saved inputs.')
        with st.container(horizontal=True, gap='small'):
            submitted = action_button(action, key='analyze_button', type='primary')
            action_button('Clear input', key='clear_input', on_click=st.session_state.update,
                          kwargs={input_key: ''})
    if submitted:
        if is_url:
            with st.spinner('Analyzing URL…'):
                link = scan_url(value, get_detector)
                result = link['result']
            if result:
                record_result(result, submitted=value, url=value.strip())
                st.html('<h2 class="ps-report-heading">Scan Results</h2>')
                show_report(result, value.strip())
            else:
                record_result(submitted=value, url=value.strip(), error=link['error'],
                              unavailable=link['normalized_url'] is not None)
                render_url_error(link, 'URL')
        elif combined:
            show_combined_analysis(value)
        else:
            with st.spinner('Analyzing message…'):
                result = analyze_sms(value)
            if result:
                links = extract_link_candidates(value)
                record_result(result, submitted=value)
                st.html('<h2 class="ps-report-heading">Scan Results</h2>')
                show_report(result, value.strip(), recognized_links=len(links), observed=message_indicators(value, links))

elif page == 'Know the Scams':
    page_heading('Scam Awareness', page, 'Recognize common tactics used in scams that target people in the Philippines.')
    show_scam_topics()

elif page == 'Safety and Reporting':
    page_heading('Scam Safety', 'What To Do If You Suspect a Scam',
                 'Take steps to protect your accounts and find the official channel for your concern.')
    show_reporting_guide()

elif page == 'Scan History':
    page_heading('Session activity', page, 'Newest scans first.')
    with st.container(key='history_actions', horizontal=True, horizontal_alignment='distribute',
                      vertical_alignment='center', gap='small'):
        count = st.empty()
        st.button('Clear history', key='clear_history', disabled=not st.session_state.history,
                  on_click=lambda: st.session_state.history.clear())
        total = len(st.session_state.history)
        count.caption(f'{total} scan' if total == 1 else f'{total} scans')
    if st.session_state.history:
        render_history(st.session_state.history)
    else:
        st.html('<div class="ps-card ps-information ps-empty">No scans in this session.</div>')
    st.caption('History is stored for this session only.')

else:
    page_heading('Model and Dataset Transparency', page,
                 'Spam Message and Phishing Website Detection Using Machine Learning')
    information_card('Purpose', 'A Second Look Before You Act',
                     'Scam messages and deceptive websites can pressure people into sharing credentials or money. PhishShield+ helps people assess suspicious messages and addresses before acting.')
    st.header('Datasets and Model Limitations', anchor=False)
    st.subheader('Training Datasets', anchor=False)
    sms, url = st.columns(2, gap='small')
    with sms:
        with st.container(border=True, height='stretch', gap='small'):
            st.markdown('#### SMS Spam Detection')
            st.markdown('[UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection)')
            st.write('UCI reports 5,574 original records. The project archive yielded 5,572 parsed messages and 5,157 cleaned records.')
            st.caption('Used to train a classifier that distinguishes spam from legitimate SMS messages.')
    with url:
        with st.container(border=True, height='stretch', gap='small'):
            st.markdown('#### Phishing URL Detection')
            st.markdown('[UCI PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)')
            st.write('UCI reports 235,795 original records. The project prepared a balanced sample of 6,000 cleaned URLs. The training audit retained 5,998 after excluding two equivalent URLs.')
            st.caption('Used to train a classifier that distinguishes phishing from legitimate URLs.')
    st.subheader('Machine Learning Approach', anchor=False)
    st.write('PhishShield+ uses two independent supervised classifiers trained on labeled examples.')
    st.markdown(
        f'- **SMS Scanner:** {escape(selected_algorithm("sms"))} classifies message text using TF-IDF, '
        'which weighs terms and short phrases by how informative they are in the collection.\n'
        f'- **URL Scanner:** {escape(selected_algorithm("url"))} classifies a URL using 17 structural features, '
        'such as address length and whether the hostname is an IP address.\n'
        '- **Combined Scanner:** Runs the SMS model on the message and the URL model on each detected link. '
        'It shows the results separately.'
    )
    st.header('Model Evaluation', anchor=False)
    show_performance(ROOT)
    st.subheader('Model Limitations', anchor=False)
    st.markdown(
        '- **International Training Data:** The models were trained on international datasets that were not collected specifically for Philippine scams.\n'
        '- **Language Coverage:** The SMS dataset may underrepresent Filipino, Taglish, Bisaya, and other Philippine-language scam patterns.\n'
        '- **Prediction Errors:** The models can flag legitimate content or miss genuine spam and phishing.\n'
        '- **URL Analysis:** The classifier checks the address without visiting the destination. It cannot establish whether a live site is malicious.\n'
        '- **Probability Estimates:** The scores are uncalibrated model estimates and cannot establish whether content is safe or dangerous.\n'
        '- **Evolving Scams:** New tactics can differ from the patterns in the training data.'
    )
    st.html("""
        <section class="ps-card ps-information ps-disclosure">
            <h3>Responsible Use and Safety</h3>
            <p>PhishShield+ is a Machine Learning-based screening tool intended to help users recognize potentially suspicious messages and website links. Its results should be used as guidance rather than definitive proof that content is safe or malicious.</p>
            <p>For sensitive transactions, users should independently verify messages and websites through official communication channels.</p>
        </section>
    """)

st.html('<footer class="ps-footer">PhishShield+</footer>')
