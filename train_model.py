import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import joblib
import os
import re

# ─────────────────────────────────────────────
# TRAINING DATA — Real phishing vs safe emails
# ─────────────────────────────────────────────
emails = [
    # PHISHING emails (label = 1)
    ("URGENT: Your account has been suspended! Click here immediately to verify your identity or lose access forever. http://fake-bank-login.xyz/verify", 1),
    ("Congratulations! You've won $1,000,000! Claim your prize now by clicking this link: http://prize-winner.ru/claim?id=293847", 1),
    ("Dear Customer, Your PayPal account is limited. Please verify your details at http://paypa1-secure.com/update immediately.", 1),
    ("WARNING: Suspicious login detected on your account. Confirm your password at http://accounts-google-login.tk/confirm", 1),
    ("Your Apple ID has been locked. Verify now at http://apple-id-support.xyz or your account will be deleted in 24 hours.", 1),
    ("FINAL NOTICE: You owe $3,847 in unpaid taxes. IRS action required. Click to pay: http://irs-payment-portal.info/pay", 1),
    ("Your Netflix subscription has expired! Update payment at http://netflix-billing-update.net/pay to continue watching.", 1),
    ("Security Alert! Someone tried to access your bank account. Confirm identity: http://secure-bank-verify.com/auth", 1),
    ("You have a pending package delivery. Confirm your address: http://delivery-tracking-now.xyz/confirm?pkg=883729", 1),
    ("ACTION REQUIRED: Your email account will be closed. Login now: http://webmail-secure-login.ru/access", 1),
    ("Dear user, click here to claim your free iPhone 15: http://free-iphone-giveaway.tk/claim?ref=email", 1),
    ("Your account password expires in 24 hours. Reset immediately: http://password-reset-secure.xyz/now", 1),
    ("ALERT: Unauthorized transaction of $849 detected. Dispute here: http://bank-dispute-portal.info/dispute", 1),
    ("Verify your Outlook account to avoid suspension: http://outlook-verify-login.xyz/confirm?user=target", 1),
    ("You qualify for a $500 Amazon gift card! Claim before it expires: http://amazon-rewards-2024.ru/gift", 1),
    ("Your cryptocurrency wallet has been compromised. Secure it: http://crypto-wallet-secure.xyz/protect", 1),
    ("IMPORTANT: Update your billing information to avoid service interruption: http://billing-update-secure.net/pay", 1),
    ("Win a luxury vacation! You've been selected. Enter details: http://vacation-prize-winner.info/enter", 1),
    ("Your LinkedIn account shows suspicious activity. Verify: http://linkedin-security-check.xyz/verify", 1),
    ("Immediate action required: Your SSN has been compromised. Protect yourself: http://ssn-protection.ru/secure", 1),
    ("Click here to unsubscribe or your information will be sold: http://unsubscribe-data.xyz/remove?email=you", 1),
    ("Dear valued member, your account requires verification: http://membership-verify.tk/confirm?id=9283", 1),
    ("You have unclaimed funds in your name! Get $2,400 now: http://unclaimed-funds-gov.info/claim?amount=2400", 1),
    ("Microsoft detected virus on your computer. Call 1-800-FAKE or click: http://microsoft-virus-support.xyz", 1),
    ("Your Dropbox storage is full. Upgrade immediately: http://dropbox-storage-upgrade.ru/upgrade?user=target", 1),

    # SAFE emails (label = 0)
    ("Hi John, just wanted to follow up on our meeting from yesterday. Can we schedule a call this week to discuss the project timeline?", 0),
    ("Your order #78234 has been shipped! Track your package at our official website. Expected delivery: Thursday.", 0),
    ("Team, please review the attached quarterly report before our Friday meeting. Let me know if you have any questions.", 0),
    ("Newsletter: This month's top articles on machine learning, Python tips, and career advice for developers.", 0),
    ("Hi there! Your GitHub pull request has been reviewed. Two comments were left by the reviewer.", 0),
    ("Reminder: Your dentist appointment is scheduled for tomorrow at 2:30 PM. Reply to confirm or reschedule.", 0),
    ("Welcome to our platform! Here's how to get started: complete your profile, explore features, and join the community.", 0),
    ("Your invoice #4521 for $149 is ready. View it in your account dashboard. Payment due in 30 days.", 0),
    ("Good morning team! Don't forget we have a company all-hands meeting on Friday at 10 AM in Conference Room B.", 0),
    ("Hi, I came across your profile on LinkedIn and wanted to connect. I work in software engineering at Google.", 0),
    ("Your Amazon order has been delivered. Rate your experience and help other shoppers.", 0),
    ("Python Weekly Digest: New releases, tutorials, and community highlights from this week.", 0),
    ("Congratulations on completing the course! Your certificate is ready to download from your profile.", 0),
    ("The document you shared with the team has been updated. Check the latest version in Google Drive.", 0),
    ("Hi Sarah, thank you for attending our webinar. Here are the slides and recording link as promised.", 0),
    ("Your subscription renewal is coming up on December 15. No action needed — we'll charge your saved card.", 0),
    ("Stack Overflow: Someone answered your question about Python decorators. View the answer here.", 0),
    ("Budget meeting notes from today: Q4 targets reviewed, new hires approved, office expansion planned for March.", 0),
    ("Hey, are you free for lunch this Thursday? There's a new place that opened near the office I wanted to try.", 0),
    ("Your flight booking confirmation: Flight AA123, New York to London, Dec 20. Check-in opens 24hrs before.", 0),
    ("Slack notification: 5 new messages in #general and 2 direct messages from your teammates.", 0),
    ("Monthly bank statement: Your account ending in 4521 statement for November is now available.", 0),
    ("Research paper accepted! Your submission to IEEE Conference has been accepted for publication.", 0),
    ("HR Update: New work-from-home policy effective January 1. Please review the attached guidelines.", 0),
    ("Thanks for your feedback! We've logged your suggestion and will consider it in our next product update.", 0),
]

print("📊 Preparing training data...")
df = pd.DataFrame(emails, columns=['text', 'label'])

# ─────────────────────────────────────────────
# FEATURE ENGINEERING
# ─────────────────────────────────────────────
def extract_features(text):
    """Extract handcrafted features from email text"""
    text_lower = text.lower()
    urls = re.findall(r'http[s]?://\S+', text)
    
    features = {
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
        'has_congratulations': int('congratulations' in text_lower or 'congrats' in text_lower),
    }
    return features

# Build feature matrix
feature_list = [extract_features(text) for text, _ in emails]
feature_df = pd.DataFrame(feature_list)
X_features = feature_df.values
y = df['label'].values

# ─────────────────────────────────────────────
# BUILD PIPELINE
# ─────────────────────────────────────────────
print("🤖 Training ML model...")

# TF-IDF on text
tfidf = TfidfVectorizer(
    max_features=500,
    ngram_range=(1, 2),
    stop_words='english',
    sublinear_tf=True
)
X_tfidf = tfidf.fit_transform(df['text']).toarray()

# Combine TF-IDF + handcrafted features
X_combined = np.hstack([X_tfidf, X_features])

# Train/test split
X_train, X_test, y_train, y_test = train_test_split(
    X_combined, y, test_size=0.2, random_state=42, stratify=y
)

# Train Random Forest
model = RandomForestClassifier(
    n_estimators=200,
    max_depth=15,
    min_samples_split=2,
    random_state=42,
    class_weight='balanced'
)
model.fit(X_train, y_train)

# Evaluate
y_pred = model.predict(X_test)
accuracy = accuracy_score(y_test, y_pred)
print(f"\n✅ Model Accuracy: {accuracy * 100:.1f}%")
print("\n📋 Classification Report:")
print(classification_report(y_test, y_pred, target_names=['Safe', 'Phishing']))
print("\n🔢 Confusion Matrix:")
cm = confusion_matrix(y_test, y_pred)
print(f"  True Safe:     {cm[0][0]}  |  False Phishing: {cm[0][1]}")
print(f"  False Safe:    {cm[1][0]}  |  True Phishing:  {cm[1][1]}")

# ─────────────────────────────────────────────
# SAVE MODEL
# ─────────────────────────────────────────────
os.makedirs('model', exist_ok=True)
joblib.dump(model, 'model/phish_model.pkl')
joblib.dump(tfidf, 'model/tfidf_vectorizer.pkl')
joblib.dump(list(feature_df.columns), 'model/feature_names.pkl')

print("\n💾 Model saved to model/phish_model.pkl")
print("🚀 Ready to run app.py!")