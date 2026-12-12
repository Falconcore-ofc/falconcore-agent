"""Train the agent's static file-scoring model on EMBER2024 (Apache-2.0, huggingface.co/datasets/joyce8/EMBER2024).

Runs on a training box (we use samson2000), not in the agent:

  python -m venv venv && venv/bin/pip install numpy lightgbm huggingface_hub scikit-learn
  PYTHONPATH=src nice -n 10 venv/bin/python tools/train_model.py --data ~/falconcore-ml/data --out model-out

Steps: download each EMBER2024 zip, stream its JSON lines into feature matrices
(src/falconcore_agent/ml.py's 696 format-independent features, computed from the dataset's
raw feature objects exactly as the agent computes them from files), delete the zip to save
disk, train LightGBM on the train split, measure on the later-dated test split, and export
the trees to file_model.json.gz for the agent's pure-Python evaluator.
"""

import argparse
import gzip
import json
import os
import random
import sys
import time
import zipfile

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from falconcore_agent.ml import vector, DIM  # noqa: E402

# (zip name, fraction of rows kept). Win32_train (12 GB zipped) does not fit the training box's free
# disk next to its services, so Win32 comes from Win32_test instead: its first 6 weeks train, its last
# 6 weeks test (same "train on the past, test on the future" split EMBER2024 uses).
TRAIN = [("ELF_train.zip", 1.0), ("PDF_train.zip", 1.0), ("Dot_Net_train.zip", 1.0), ("Win64_train.zip", 1.0)]
TEST = [("ELF_test.zip", 1.0), ("PDF_test.zip", 1.0), ("Dot_Net_test.zip", 1.0), ("Win64_test.zip", 1.0)]
SPLIT = [("Win32_test.zip", 1.0, 6)]   # (zip, fraction, weeks used for training)
DISK_RESERVE = 6 * 1024 ** 3           # never leave the box with less than this free


def featurize(data_dir, name, frac, seed=7):
    npz = os.path.join(data_dir, name.replace(".zip", ".npz"))
    if os.path.exists(npz):
        return npz
    from huggingface_hub import hf_hub_download, HfApi
    import shutil
    size = next((s.size for s in HfApi().list_repo_tree("joyce8/EMBER2024", repo_type="dataset")
                 if getattr(s, "path", "") == name), 0)
    if shutil.disk_usage(data_dir).free - size * 1.6 < DISK_RESERVE:
        raise SystemExit(f"not enough free disk for {name} ({size / 1e9:.1f} GB); stopping")
    zpath = hf_hub_download("joyce8/EMBER2024", name, repo_type="dataset", local_dir=data_dir)
    rng = random.Random(seed)
    chunks, rows, y, kinds, weeks = [], [], [], [], []
    with zipfile.ZipFile(zpath) as z:
        for week, member in enumerate(sorted(m for m in z.namelist() if m.endswith(".jsonl"))):
            with z.open(member) as f:
                for line in f:
                    if frac < 1.0 and rng.random() > frac:
                        continue
                    d = json.loads(line)
                    if d.get("label") not in (0, 1):
                        continue
                    try:
                        rows.append(vector(d))
                    except (KeyError, TypeError):
                        continue
                    if len(rows) >= 5000:  # keep memory flat: python lists of floats are ~25x numpy
                        chunks.append(np.asarray(rows, dtype=np.float32))
                        rows = []
                    y.append(d["label"])
                    kinds.append(d.get("file_type") or "?")
                    weeks.append(week)
    if rows:
        chunks.append(np.asarray(rows, dtype=np.float32))
    X = np.concatenate(chunks) if chunks else np.zeros((0, DIM), dtype=np.float32)
    np.savez(npz, X=X, y=np.asarray(y, dtype=np.int8), kind=np.asarray(kinds), week=np.asarray(weeks, dtype=np.int16))
    os.remove(zpath)
    print(f"{name}: {len(y)} rows ({sum(y)} malicious)", flush=True)
    return npz


def load(paths, select=None):
    """Concatenate npz files; select(path, npz) -> boolean row mask or None for all rows."""
    Xs, ys, ks = [], [], []
    for p in paths:
        d = np.load(p)
        m = select(p, d) if select else None
        X, y, k = d["X"], d["y"], d["kind"]
        if m is not None:
            X, y, k = X[m], y[m], k[m]
        Xs.append(X), ys.append(y), ks.append(k)
        del d
    return np.concatenate(Xs), np.concatenate(ys), np.concatenate(ks)


def export(booster, threshold, meta):
    dump = booster.dump_model()
    trees = []
    for t in dump["tree_info"]:
        nodes = []

        def walk(n):
            idx = len(nodes)
            nodes.append(None)
            if "leaf_value" in n:
                nodes[idx] = [-1, 0.0, 0, 0, round(n["leaf_value"], 7)]
                return idx
            assert n.get("decision_type", "<=") == "<=", n.get("decision_type")
            left = walk(n["left_child"])
            right = walk(n["right_child"])
            # missing values never occur in these features; NaN goes left in the evaluator
            nodes[idx] = [n["split_feature"], float(n["threshold"]), left, right, 0.0]
            return idx

        walk(t["tree_structure"])
        trees.append(nodes)
    return {"format": 1, "dim": DIM, "threshold": threshold, "meta": meta, "trees": trees}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--rounds", type=int, default=600)
    ap.add_argument("--fpr", type=float, default=0.01, help="false-positive rate the threshold is set for")
    a = ap.parse_args()
    os.makedirs(a.data, exist_ok=True)
    os.makedirs(a.out, exist_ok=True)
    tr = [featurize(a.data, n, f) for n, f in TRAIN]
    te = [featurize(a.data, n, f) for n, f in TEST]
    sp = {featurize(a.data, n, f): w for n, f, w in SPLIT}

    import lightgbm as lgb
    from sklearn.metrics import roc_auc_score, roc_curve
    X, y, _ = load(tr + list(sp), lambda p, d: (d["week"] < sp[p]) if p in sp else None)
    Xt, yt, kt = load(te + list(sp), lambda p, d: (d["week"] >= sp[p]) if p in sp else None)
    print(f"train {X.shape} test {Xt.shape}", flush=True)
    params = {"objective": "binary", "metric": "auc", "learning_rate": 0.05, "num_leaves": 63,
              "min_data_in_leaf": 50, "feature_fraction": 0.6, "bagging_fraction": 0.8, "bagging_freq": 1,
              "lambda_l2": 1.0, "num_threads": a.threads, "verbose": -1, "max_bin": 255}
    t0 = time.time()
    booster = lgb.train(params, lgb.Dataset(X, y, free_raw_data=True), num_boost_round=a.rounds,
                        valid_sets=[lgb.Dataset(Xt, yt)], callbacks=[lgb.log_evaluation(50)])
    p = booster.predict(Xt)
    auc = roc_auc_score(yt, p)
    fpr, tpr, thr = roc_curve(yt, p)
    i = max(j for j in range(len(fpr)) if fpr[j] <= a.fpr)
    threshold = float(thr[i])
    per_kind = {}
    for k in sorted(set(kt)):
        m = kt == k
        if len(set(yt[m])) == 2:
            pk = p[m] >= threshold
            per_kind[k] = {"auc": round(float(roc_auc_score(yt[m], p[m])), 4), "n": int(m.sum()),
                           "detection_rate": round(float(pk[yt[m] == 1].mean()), 4),
                           "false_positive_rate": round(float(pk[yt[m] == 0].mean()), 4)}
    meta = {"dataset": "EMBER2024", "trained": time.strftime("%Y-%m-%d"), "train_rows": int(len(y)),
            "test_rows": int(len(yt)), "test_auc": round(float(auc), 4), "fpr_target": a.fpr,
            "detection_rate_at_threshold": round(float(tpr[i]), 4), "per_type": per_kind,
            "train_seconds": int(time.time() - t0)}
    print(json.dumps(meta, indent=1), flush=True)
    booster.save_model(os.path.join(a.out, "file_model.lgb"))
    with gzip.open(os.path.join(a.out, "file_model.json.gz"), "wt") as f:
        json.dump(export(booster, threshold, meta), f, separators=(",", ":"))
    # parity: the agent's evaluator must agree with LightGBM
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
    from falconcore_agent.ml import TreeModel
    tm = TreeModel.load(os.path.join(a.out, "file_model.json.gz"))
    idx = np.random.default_rng(1).choice(len(yt), size=min(2000, len(yt)), replace=False)
    diff = max(abs(tm.predict(Xt[j].tolist()) - p[j]) for j in idx)
    print(f"max |agent - lightgbm| on 2000 test rows: {diff:.2e}", flush=True)
    with open(os.path.join(a.out, "metrics.json"), "w") as f:
        json.dump({**meta, "evaluator_max_diff": diff}, f, indent=1)


if __name__ == "__main__":
    main()
