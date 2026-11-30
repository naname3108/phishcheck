"""Train the PhishCheck domain model and export it for the API and the browser.

Usage:
    python training/train.py data/PhiUSIIL_Phishing_URL_Dataset.csv

Writes web/model/model.json, known_domains.txt and rules.json.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from phishcheck import brands  # noqa: E402
from phishcheck.engine import InvalidURL, Model, check_url, matches_suffix, parse, registrable_domain, strip_www  # noqa: E402

OUT = ROOT / "web" / "model"    # read by both the browser and the API
NGRAMS = (2, 4)


def scores(y, p):
    return {k: round(float(f(y, p)), 4) for k, f in
            [("accuracy", accuracy_score), ("precision", precision_score),
             ("recall", recall_score), ("f1", f1_score)]}


def main(csv):
    df = pd.read_csv(csv, usecols=["URL", "label"])
    df["y"] = 1 - df["label"]                      # 1 = phishing (PhiUSIIL uses 1 = legitimate)

    def domain_of(u):
        try:
            return registrable_domain(strip_www(parse(u)["host"]))
        except InvalidURL:
            return None

    df["domain"] = [domain_of(u) for u in df["URL"]]
    dropped = df["domain"].isna().sum()
    df = df.dropna(subset=["domain"])
    print(f"Dropped {dropped} URLs that aren't valid http(s) links")
    print(f"{len(df):,} URLs, {df['domain'].nunique():,} domains, phishing rate {df['y'].mean():.3f}")

    # Split by domain so no domain appears in both train and test.
    tr, te = next(GroupShuffleSplit(1, test_size=0.2, random_state=1).split(df, groups=df["domain"]))
    train, test = df.iloc[tr], df.iloc[te]

    def fit(frame):
        # Platform and big-brand domains are handled by rules, not by the n-gram model.
        skip = frame["URL"].map(lambda u: matches_suffix(parse(u)["host"], brands.HOSTING)) | \
            frame["domain"].isin(brands.TRUSTED)
        doms = frame[~skip].groupby("domain")["y"].max()   # one row per domain: phishing if any URL was
        vec = TfidfVectorizer(analyzer="char_wb", ngram_range=NGRAMS, min_df=20, sublinear_tf=True)
        X = vec.fit_transform(doms.index)
        clf = LogisticRegression(C=2, max_iter=3000, class_weight="balanced").fit(X, doms.values)
        return vec, clf, doms

    def export(vec, clf, frame, doms, metrics):
        idf = vec.idf_
        feats = [[g, round(float(idf[i]), 5), round(float(clf.coef_[0][i]), 5)]
                 for g, i in sorted(vec.vocabulary_.items())]
        tld = frame.assign(t=frame["domain"].str.rsplit(".", n=1).str[-1]).groupby("t")["y"].agg(["mean", "count"])
        risky = sorted(tld[(tld["count"] >= 300) & (tld["mean"] >= 0.95)].index)
        OUT.mkdir(exist_ok=True)
        (OUT / "model.json").write_text(json.dumps({
            "ngram_range": list(NGRAMS), "intercept": round(float(clf.intercept_[0]), 5),
            "features": feats, "risky_tlds": risky, "metrics": metrics,
        }, separators=(",", ":")))
        mixed = set(frame.groupby("domain")["y"].max().loc[lambda s: s == 1].index)
        known = sorted(set(doms[doms == 0].index) - mixed - brands.HOSTING)
        (OUT / "known_domains.txt").write_text("\n".join(known) + "\n")
        (OUT / "rules.json").write_text(json.dumps({
            "brands": brands.BRANDS, "trusted": sorted(brands.TRUSTED),
            "hosting": sorted(brands.HOSTING), "suspicious_words": brands.SUSPICIOUS_WORDS,
        }, indent=1))

    # 1) Evaluate on held-out domains.
    vec, clf, doms = fit(train)
    test_doms = test.groupby("domain")["y"].max()
    model_metrics = scores(test_doms.values, clf.predict(vec.transform(test_doms.index)))
    print("Domain model on unseen domains:", model_metrics)

    export(vec, clf, train, doms, {})
    m = Model()
    sample = test.sample(20000, random_state=1)
    verdicts = [check_url(u, m)["verdict"] for u in sample["URL"]]
    full = scores(sample["y"], [v != "safe" for v in verdicts])
    print("Full check (model + rules) on 20,000 URLs from unseen domains:", full)

    # 2) Refit on everything for the shipped model.
    metrics = {"domain_model_unseen_domains": model_metrics, "full_check_unseen_domains": full,
               "urls": int(len(df)), "domains": int(df["domain"].nunique())}
    vec, clf, doms = fit(df)
    export(vec, clf, df, doms, metrics)
    print(f"Exported {len(vec.vocabulary_):,} n-grams to {OUT}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/PhiUSIIL_Phishing_URL_Dataset.csv")
