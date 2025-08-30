
import math
import re
from typing import Dict, Any

import streamlit as st

# Try to import zxcvbn (optional). If not installed, we'll use fallback logic.
try:
    from zxcvbn import zxcvbn  # type: ignore
    HAS_ZXCVBN = True
except Exception:
    HAS_ZXCVBN = False


# ---------- Helper / Fallback estimators ----------
COMMON_PASSWORDS = {
    '123456', 'password', '123456789', '12345678', '12345', 'qwerty', 'abc123',
    'football', '111111', '1234567', 'iloveyou', 'admin', 'welcome', 'monkey'
}


def estimate_entropy(password: str) -> float:
    """Rough entropy estimation in bits using character pool sizing."""
    if not password:
        return 0.0
    pool = 0
    if re.search(r'[0-9]', password):
        pool += 10
    if re.search(r'[a-z]', password):
        pool += 26
    if re.search(r'[A-Z]', password):
        pool += 26
    if re.search(r'[^0-9A-Za-z]', password):
        pool += 32  # rough count for punctuation/symbols
    # ensure minimum pool
    pool = max(pool, 2)
    return len(password) * math.log2(pool)


def fallback_analyze(password: str) -> Dict[str, Any]:
    """Return a dictionary with fallback analysis: score (0-4), entropy, suggestions."""
    pw = password or ""
    entropy = estimate_entropy(pw)

    suggestions = []
    score = 0

    if pw.lower() in COMMON_PASSWORDS:
        suggestions.append("This is a very common password — avoid it.")
        score = 0
    else:
        # length contribution
        if len(pw) >= 12:
            score += 2
        elif len(pw) >= 8:
            score += 1

        # variety of character classes
        classes = 0
        classes += bool(re.search(r'[a-z]', pw))
        classes += bool(re.search(r'[A-Z]', pw))
        classes += bool(re.search(r'[0-9]', pw))
        classes += bool(re.search(r'[^0-9A-Za-z]', pw))
        if classes >= 3:
            score += 2
        elif classes == 2:
            score += 1

        # repeated characters penalty
        if re.search(r'(.)\1{3,}', pw):
            suggestions.append('Avoid long repeated characters or sequences (e.g., "aaaa").')
            score = max(score - 1, 0)

        # keyboard sequences
        if re.search(r'(?i)(qwerty|asdf|zxcvbn|password|1234|abcd)', pw):
            suggestions.append('Avoid simple keyboard patterns or obvious sequences.')
            score = max(score - 1, 0)

    # normalize score to 0-4
    score = max(0, min(4, score))

    # generic suggestions
    if len(pw) < 8:
        suggestions.append('Make your password at least 8 characters; 12+ is better.')
    if classes < 3:
        suggestions.append('Use a mix of uppercase, lowercase, numbers, and symbols.')
    if not suggestions:
        suggestions.append('Good job — consider using a password manager for unique passwords.')

    # crack time estimate (very rough): use entropy to estimate seconds to crack
    # assume 10^10 guesses/sec (modern attack/botnets), so time_seconds = 2^entropy / 1e10
    try:
        seconds = 2 ** (entropy) / 1e10 if entropy > 0 else 0
    except OverflowError:
        seconds = float('inf')

    return {
        'score': score,
        'entropy': round(entropy, 2),
        'suggestions': suggestions,
        'crack_time_seconds': seconds,
    }


# ---------- Main Streamlit App ----------

st.set_page_config(page_title='Password Strength Meter', page_icon='🔐', layout='centered')

st.title('🔐 Password Strength Meter')
st.write('Type a password below to see a strength estimate, entropy estimate, and suggestions.')

col1, col2 = st.columns([2, 1])
with col1:
    password = st.text_input('Enter password', type='password')
    show_password = st.checkbox('Show password')
    if show_password and password:
        st.code(password)

with col2:
    st.markdown('**Options**')
    use_zxcvbn = st.checkbox('Prefer zxcvbn (if installed)', value=True)
    show_details = st.checkbox('Show detailed analysis', value=True)

if not password:
    st.info('Enter a password to analyze its strength.')
    st.stop()

# Use zxcvbn if available and selected
if HAS_ZXCVBN and use_zxcvbn:
    try:
        z = zxcvbn(password)
        score = z.get('score', 0)  # 0..4
        entropy = round(z.get('entropy', 0.0), 2)
        suggestions = []
        feedback = z.get('feedback', {}) or {}
        if feedback.get('warning'):
            suggestions.append(feedback['warning'])
        if feedback.get('suggestions'):
            suggestions.extend(feedback['suggestions'])
        # zxcvbn provides crack_times_display which is user-friendly
        crack_time = z.get('crack_times_seconds', {}).get('offline_fast_hashing_1e10_per_second', None)
        analysis = {
            'score': int(score),
            'entropy': entropy,
            'suggestions': suggestions or ['No specific suggestions.'],
            'crack_time_seconds': crack_time,
            'raw': z,
        }
    except Exception as e:
        st.warning('zxcvbn failed — using fallback estimator. Error: %s' % str(e))
        analysis = fallback_analyze(password)
else:
    analysis = fallback_analyze(password)

# Map score 0..4 to label and color
SCORE_LABELS = {
    0: ('Very weak', '#ff4b4b'),
    1: ('Weak', '#ff8a4b'),
    2: ('Fair', '#ffda4b'),
    3: ('Strong', '#9be564'),
    4: ('Very strong', '#3bd94b'),
}

score = int(analysis['score'])
label, color = SCORE_LABELS.get(score, ('Unknown', '#cccccc'))

# Show meter
st.subheader('Strength')
st.markdown(f"**{label}** (score: {score}/4)")
progress = int((score / 4) * 100)
st.progress(progress)

# Display entropy and crack time
st.subheader('Estimates')
cols = st.columns(3)
cols[0].metric('Entropy (bits)', f"{analysis['entropy']}")
# Present crack time in human readable form
ct = analysis.get('crack_time_seconds')

def human_time(seconds: float) -> str:
    if seconds is None:
        return 'N/A'
    if seconds == float('inf'):
        return 'Very long'
    sec = int(seconds)
    if sec < 60:
        return f"{sec} seconds"
    m = sec // 60
    if m < 60:
        return f"{m} minutes"
    h = m // 60
    if h < 24:
        return f"{h} hours"
    d = h // 24
    if d < 365:
        return f"{d} days"
    years = d // 365
    return f"{years} years"

cols[1].metric('Estimated crack time', human_time(ct))
cols[2].metric('Length', len(password))

# Suggestions and details
st.subheader('Suggestions')
for s in analysis['suggestions'][:8]:
    st.write('•', s)

if show_details:
    st.subheader('Detailed analysis (debug)')
    st.json({k: v for k, v in analysis.items() if k != 'raw'})
    if 'raw' in analysis:
        st.write('Raw zxcvbn output:')
        st.json(analysis['raw'])

st.markdown('---')
st.write('Tips: Use a passphrase (multiple random words), add numbers and symbols, and use a password manager to create and store unique passwords for every site.')

