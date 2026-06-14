from flask import Flask, render_template, request, jsonify, session
import joblib
import numpy as np
import re
import os
from datetime import datetime

app = Flask(__name__)
app.secret_key = "phishguard_secret_2026"

# Load model
model = joblib.load('model/phish_model.pkl')
tfidf = joblib.load('model/tfidf_vectorizer.pkl')

def extract_features(text):
    text_lower = text.lower()
    urls = re.findall(r'http[s]?://\S+', text)
    return {
        'has_url': int(len(urls) > 0),
        'url_count': len(urls),
        'has_suspicious_tld': int(any(u for u in urls if any(
            tld in u for tld in ['.xyz', '.tk', '.ru', '.info', '.net/pay', '.info/']
        ))),
        'has_ip_url': int(any(re.search(r'\d+\.\d+\.\d+\.\d+', u) for u in urls)),
        'text_length': len(text),
        'exclamation_count': text.count('!'),
        'question_count': text.count('?'),
        'has_urgency': int(any(w in text_lower for w in [
            'urgent', 'immediately', 'action required', 'final notice',
            'suspended', 'expires', 'limited', 'verify now', 'click here'
        ])),
        'has_money': int(any(w in text_lower for w in [
            '$', 'prize', 'winner', 'claim', 'reward', 'gift card',
            'free', 'won', 'lottery', 'million', 'funds'
        ])),
        'has_threat': int(any(w in text_lower for w in [
            'suspended', 'deleted', 'locked', 'closed', 'terminated',
            'compromised', 'unauthorized', 'suspicious', 'alert', 'warning'
        ])),
        'has_personal_request': int(any(w in text_lower for w in [
            'password', 'ssn', 'social security', 'credit card',
            'bank account', 'billing', 'payment', 'verify your'
        ])),
        'caps_ratio': sum(1 for c in text if c.isupper()) / max(len(text), 1),
        'word_count': len(text.split()),
        'has_dear': int('dear' in text_lower),
        'has_congratulations': int('congratulations' in text_lower),
    }

def analyze_email(text):
    features = extract_features(text)
    feature_arr = np.array(list(features.values())).reshape(1, -1)
    tfidf_arr = tfidf.transform([text]).toarray()
    X = np.hstack([tfidf_arr, feature_arr])

    prediction = model.predict(X)[0]
    proba = model.predict_proba(X)[0]
    confidence = float(max(proba) * 100)
    phish_prob = float(proba[1] * 100)

    # Red flags
    red_flags = []
    urls = re.findall(r'http[s]?://\S+', text)
    if features['has_url']:
        red_flags.append({'flag': 'Contains URLs', 'detail': f'{features["url_count"]} URL(s) found', 'severity': 'medium'})
    if features['has_suspicious_tld']:
        red_flags.append({'flag': 'Suspicious Domain', 'detail': 'URL uses uncommon TLD (.xyz, .tk, .ru)', 'severity': 'high'})
    if features['has_urgency']:
        red_flags.append({'flag': 'Urgency Language', 'detail': 'Uses pressure words to force quick action', 'severity': 'high'})
    if features['has_money']:
        red_flags.append({'flag': 'Money/Prize Mention', 'detail': 'Mentions rewards, prizes, or financial gain', 'severity': 'high'})
    if features['has_threat']:
        red_flags.append({'flag': 'Threat Language', 'detail': 'Threatens account suspension or data loss', 'severity': 'high'})
    if features['has_personal_request']:
        red_flags.append({'flag': 'Requests Personal Info', 'detail': 'Asks for password, SSN, or payment details', 'severity': 'critical'})
    if features['exclamation_count'] > 2:
        red_flags.append({'flag': 'Excessive Punctuation', 'detail': f'{features["exclamation_count"]} exclamation marks', 'severity': 'low'})
    if features['caps_ratio'] > 0.1:
        red_flags.append({'flag': 'Excessive Capitals', 'detail': f'{features["caps_ratio"]*100:.0f}% of text is uppercase', 'severity': 'low'})

    # Safe signals
    safe_signals = []
    if not features['has_url']:
        safe_signals.append('No suspicious URLs detected')
    if not features['has_urgency']:
        safe_signals.append('No urgency/pressure language')
    if not features['has_personal_request']:
        safe_signals.append('No requests for personal information')
    if features['word_count'] > 20 and not features['has_threat']:
        safe_signals.append('Normal conversational tone')

    return {
        'prediction': 'phishing' if prediction == 1 else 'safe',
        'confidence': round(confidence, 1),
        'phish_probability': round(phish_prob, 1),
        'safe_probability': round(100 - phish_prob, 1),
        'red_flags': red_flags,
        'safe_signals': safe_signals,
        'features': features,
        'urls_found': urls,
        'word_count': features['word_count'],
        'timestamp': datetime.now().strftime("%d %b %Y, %I:%M %p")
    }

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.get_json()
    text = data.get('text', '').strip()
    if not text:
        return jsonify({'error': 'No email text provided'}), 400
    if len(text) < 10:
        return jsonify({'error': 'Email text too short'}), 400

    result = analyze_email(text)

    # Save to history
    if 'history' not in session:
        session['history'] = []
    session['history'] = [{
        'preview': text[:60] + '...' if len(text) > 60 else text,
        'prediction': result['prediction'],
        'confidence': result['confidence'],
        'timestamp': result['timestamp']
    }] + session['history'][:9]
    session.modified = True

    return jsonify(result)

@app.route('/history')
def history():
    return jsonify(session.get('history', []))

@app.route('/clear-history', methods=['POST'])
def clear_history():
    session['history'] = []
    return jsonify({'success': True})

if __name__ == '__main__':
    app.run(debug=True)