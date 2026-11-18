"""Train an experimental URL classifier only from a properly sourced dataset.
The runtime risk assessment does not use this small starter model as ground truth.
Dataset CSV must have columns: url,label (0=benign, 1=phishing).
"""
from pathlib import Path
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix

BASE = Path(__file__).resolve().parent
DATA = BASE.parent / 'dataset' / 'urls.csv'
OUT = BASE / 'phishing_model.pkl'
df = pd.read_csv(DATA).dropna(subset=['url','label'])
df['url'] = df.url.astype(str).str.strip()
df = df[df.url.str.len() > 5].drop_duplicates('url')
if not {'url','label'}.issubset(df.columns): raise ValueError('CSV must contain url,label columns')
if len(df) < 500 or df.label.nunique() != 2:
    raise SystemExit(f'Refusing to train: need at least 500 unique labelled URLs and both classes; found {len(df)}. Obtain a licensed, representative dataset first.')
X_train,X_test,y_train,y_test=train_test_split(df.url,df.label,test_size=.2,random_state=42,stratify=df.label)
model=Pipeline([('tfidf',TfidfVectorizer(analyzer='char',ngram_range=(3,5),min_df=2,max_features=250000)),('classifier',LogisticRegression(max_iter=1500,class_weight='balanced'))])
model.fit(X_train,y_train)
pred=model.predict(X_test)
print(classification_report(y_test,pred,digits=4)); print('Confusion matrix:\n',confusion_matrix(y_test,pred))
joblib.dump(model,OUT); print(f'Saved experimental model to {OUT}')
