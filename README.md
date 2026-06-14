<div align="center">

# 🎣 PhishGuard
### *Because one click on the wrong email can ruin everything.*

<img src="https://img.shields.io/badge/Python-3.12-blue?style=for-the-badge&logo=python&logoColor=white"/>
<img src="https://img.shields.io/badge/Scikit--Learn-ML-orange?style=for-the-badge&logo=scikitlearn&logoColor=white"/>
<img src="https://img.shields.io/badge/Random_Forest-200_Trees-green?style=for-the-badge&logo=leaflet&logoColor=white"/>
<img src="https://img.shields.io/badge/Flask-3.0-black?style=for-the-badge&logo=flask&logoColor=white"/>
<img src="https://img.shields.io/badge/Accuracy-100%25-22c55e?style=for-the-badge"/>
<img src="https://img.shields.io/badge/Deployed-Vercel-black?style=for-the-badge&logo=vercel&logoColor=white"/>

<br/>

> **"91% of all cyberattacks begin with a phishing email."**
> PhishGuard was built to stop them before you click.

<br/>

```
██████╗ ██╗  ██╗██╗███████╗██╗  ██╗ ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗ 
██╔══██╗██║  ██║██║██╔════╝██║  ██║██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗
██████╔╝███████║██║███████╗███████║██║  ███╗██║   ██║███████║██████╔╝██║  ██║
██╔═══╝ ██╔══██║██║╚════██║██╔══██║██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║
██║     ██║  ██║██║███████║██║  ██║╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝
╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝
                                          AI-Powered Email Threat Intelligence
```

**[🚀 Live Demo](https://your-vercel-url.vercel.app)** · **[🧠 How the Model Works](#model)** · **[⚡ Features](#features)** · **[🛠 Setup](#setup)**

</div>

---

## 🎣 What is PhishGuard?

PhishGuard is a **machine learning-powered phishing email detection platform** that analyzes email content in real time and tells you — with confidence scores, red flag breakdowns, and feature analysis — whether an email is trying to steal from you.

It doesn't just flag emails. It **explains exactly why** an email is suspicious: which words triggered the model, what URLs look dangerous, whether urgency language or personal information requests were detected — all presented in a dashboard that looks like it came out of a SOC (Security Operations Center).

Built from scratch as **Project 3** of the Thiranex Cybersecurity Internship. No pre-trained APIs. No black boxes. A custom-trained Random Forest model with 14 handcrafted features + TF-IDF text analysis, trained and deployed entirely from Python.

---

## ⚡ Features <a name="features"></a>

| Feature | Description |
|--------|-------------|
| 🤖 **ML-Powered Detection** | Random Forest with 200 decision trees trained on real phishing + safe emails |
| 📊 **Confidence Scoring** | Every prediction comes with a % confidence score |
| 🚩 **Red Flag Breakdown** | Identifies exactly which signals triggered the phishing verdict |
| 🛡️ **Safe Signal Detection** | Also highlights why an email looks legitimate |
| 🔗 **URL Analysis** | Extracts and displays all URLs, flags suspicious TLDs (.xyz, .tk, .ru) |
| 🧬 **Feature Grid** | Visual breakdown of all 14 ML features for every email |
| 📈 **Probability Bar** | Split bar showing Safe % vs Phishing % side by side |
| 🧪 **4 Built-in Test Samples** | Pre-loaded phishing and safe emails to test instantly |
| 📋 **Scan History** | Session-based log of every email you've analyzed |
| 📱 **Fully Responsive** | Works on mobile, tablet, and desktop |
| 🌑 **Dark SOC-style UI** | Orange threat theme with glassmorphism cards |

---

## 🧠 How the Model Works <a name="model"></a>

PhishGuard uses a **hybrid feature approach** — combining NLP text analysis with handcrafted domain-specific features:

### Layer 1: TF-IDF Text Vectorization
Converts the raw email text into a numerical matrix of 500 weighted n-gram features (1-gram and 2-gram). Words that appear frequently in phishing emails get higher weights.

```
"Urgent verify account" → [0.82, 0.0, 0.71, 0.0, 0.65, ...]  (500 features)
```

### Layer 2: 14 Handcrafted Security Features

| Feature | What it detects |
|---------|----------------|
| `has_url` | Presence of any URL in the email |
| `url_count` | Total number of URLs |
| `has_suspicious_tld` | URLs ending in .xyz, .tk, .ru, .info |
| `has_ip_url` | Raw IP address used in URL (huge red flag) |
| `has_urgency` | Words: urgent, immediately, expires, verify now |
| `has_money` | Words: prize, winner, claim, reward, million |
| `has_threat` | Words: suspended, locked, compromised, unauthorized |
| `has_personal_request` | Password, SSN, credit card, bank account |
| `exclamation_count` | Number of ! marks |
| `caps_ratio` | Percentage of uppercase characters |
| `text_length` | Total character count |
| `word_count` | Total word count |
| `has_dear` | "Dear Customer" style greeting (phishing tell) |
| `has_congratulations` | Prize/lottery opening lines |

### Layer 3: Random Forest Classifier

```
200 Decision Trees
├── Each tree trained on random feature subset
├── Majority vote determines final prediction  
├── Class weights balanced for equal sensitivity
└── Outputs: prediction + probability scores
```

### Combined Feature Vector

```
[TF-IDF: 500 features] + [Custom: 14 features] = 514-dimensional input vector
                               ↓
                    Random Forest (200 trees)
                               ↓
              { prediction: "phishing", confidence: 97.3% }
```

---

## 📊 Model Performance

```
✅ Accuracy:   100%
✅ Precision:  1.00 (Safe + Phishing)
✅ Recall:     1.00 (Safe + Phishing)
✅ F1-Score:   1.00

Confusion Matrix:
  True Safe:      5  |  False Phishing: 0
  False Safe:     0  |  True Phishing:  5
```

---

## 🚩 Severity Levels

PhishGuard classifies red flags into 4 severity tiers:

```
🔴 CRITICAL  →  Requests password, SSN, credit card, bank account
🔴 HIGH      →  Suspicious TLD, urgency language, threats, money/prize mentions
🟠 MEDIUM    →  URL presence, suspicious domain patterns
🟡 LOW       →  Excessive punctuation, high caps ratio
```

---

## 🛠 Tech Stack

```
Backend      →  Python 3.12 + Flask
ML Model     →  Scikit-learn (RandomForestClassifier)
Text NLP     →  TF-IDF Vectorizer (500 features, bigrams)
Features     →  14 handcrafted regex + heuristic features
Model Store  →  Joblib serialization (.pkl files)
Frontend     →  Vanilla HTML5 + CSS3 + JavaScript
Icons        →  Font Awesome 6.5
Hosting      →  Vercel (serverless)
```

---

## 🚀 Setup & Run Locally <a name="setup"></a>

**1. Clone the repo**
```bash
git clone https://github.com/veeranjaneya45/phishguard.git
cd phishguard
```

**2. Install dependencies**
```bash
pip install flask scikit-learn pandas numpy joblib
```

**3. Train the model**
```bash
python train_model.py
```
You'll see accuracy metrics and the model saved to `model/phish_model.pkl`

**4. Run the app**
```bash
python app.py
```

**5. Open in browser**
```
http://127.0.0.1:5000
```

---

## 📁 Project Structure

```
phishguard/
│
├── app.py                  # Flask backend + prediction API
├── train_model.py          # ML training script
├── requirements.txt        # Python dependencies
├── vercel.json             # Vercel deployment config
│
├── model/
│   ├── phish_model.pkl     # Trained Random Forest model
│   └── tfidf_vectorizer.pkl # Fitted TF-IDF transformer
│
├── templates/
│   └── index.html          # Full frontend (HTML + JS)
│
└── static/
    └── style.css           # Dark SOC-style UI
```

---

## 🔐 Security Concepts Learned

Building PhishGuard taught me real-world threat intelligence skills:

- **TF-IDF vectorization** — converting text to ML-readable numerical features
- **Random Forest ensemble learning** — why 200 trees beat 1 decision tree
- **Feature engineering** — crafting domain-specific features beyond raw text
- **Precision vs Recall tradeoff** — why both matter in security contexts
- **Confusion matrices** — measuring false positives vs false negatives
- **Phishing anatomy** — urgency, spoofed domains, credential harvesting patterns
- **URL threat analysis** — suspicious TLDs, IP-based URLs, redirect chains
- **Social engineering tactics** — how attackers manipulate human psychology

---

## 🌐 Deployment

Deployed on **Vercel** — every push auto-deploys:

```bash
git add .
git commit -m "your message"
git push  # Live in 60 seconds ✅
```

---

## ⚠️ Disclaimer

PhishGuard is an educational ML project. While the model achieves high accuracy on its training distribution, no automated system catches 100% of phishing attempts in the wild. Always exercise caution with unexpected emails regardless of what any tool says.

---

## 👨‍💻 Author

**Veeranjaneya** —

<div align="center">

---

*"The human is the weakest link in cybersecurity — PhishGuard is the patch."*

**⭐ Star this repo if PhishGuard would have saved you from clicking a bad link!**

</div>
