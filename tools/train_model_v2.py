"""Train the v2 file model on the full EMBER2024 PE + ELF + PDF data (Apache-2.0,
huggingface.co/datasets/joyce8/EMBER2024). Runs on the training box (samson2000), never in the agent.

  venv/bin/pip install numpy lightgbm huggingface_hub scikit-learn requests psutil packaging
  PYTHONPATH=src nice -n 10 venv/bin/python tools/train_model_v2.py --data data2 --out model-v2 featurize
  PYTHONPATH=src nice -n 10 venv/bin/python tools/train_model_v2.py --data data2 --out model-v2 train

featurize: reads each zip straight from Hugging Face with HTTP range requests (no local copy, so the
  12 GB Win32 train set fits a small disk), turns every row into src/falconcore_agent/ml_pe.py's 2560
  features (the agent's own code, checked against EMBER2024's reference vectorizer), and writes one
  compressed .npz per weekly file. Resumable: finished weeks are skipped.
train: LightGBM over all weekly files without loading them all at once (lgb.Sequence). The last two
  weeks of the train split are held out for early stopping and model selection; the later-dated test
  split and the evasive-malware challenge set are only scored once, for the chosen model. Every
  configuration's numbers go to search.jsonl, so a long search can be stopped and resumed.
"""

import argparse
import gzip
import json
import os
import sys
import time
import zipfile
import zlib
from concurrent.futures import ProcessPoolExecutor

import lightgbm as lgb
import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from falconcore_agent import ml_pe  # noqa: E402

REPO = "datasets/joyce8/EMBER2024"
TRAIN_ZIPS = ["Win32_train.zip", "Win64_train.zip", "Dot_Net_train.zip", "ELF_train.zip", "PDF_train.zip"]
TEST_ZIPS = ["Win32_test.zip", "Win64_test.zip", "Dot_Net_test.zip", "ELF_test.zip", "PDF_test.zip"]
CHALLENGE_ZIPS = ["challenge.zip"]
DIM = ml_pe.DIM
MIN_FREE = 4 * 1024 ** 3
# Win32 and Win64 weeks hold 30-65k files each, ELF and PDF weeks a few hundred: capping every week keeps the
# types balanced, the features on disk (~7 GB) and the binned training set in memory. The sample is a fixed
# random permutation per week, so a re-run picks the same rows.
WEEK_CAP = {"train": 15_000, "test": 15_000, "challenge": None}


def _sample(n, out):
    split = os.path.basename(out).split("__")[0]
    cap = WEEK_CAP.get(split)
    if cap is None or n <= cap:
        return None
    rng = np.random.default_rng(zlib.crc32(os.path.basename(out).encode()))
    return np.sort(rng.permutation(n)[:cap])

# Ordered roughly from what the first model used to bigger, slower ones; the search keeps going while
# the held-out weeks keep improving, and every result is kept.
CONFIGS = [
    {"learning_rate": 0.05, "num_leaves": 127, "min_data_in_leaf": 50, "feature_fraction": 0.5, "bagging_fraction": 0.8},
    {"learning_rate": 0.03, "num_leaves": 255, "min_data_in_leaf": 50, "feature_fraction": 0.5, "bagging_fraction": 0.8},
    {"learning_rate": 0.03, "num_leaves": 511, "min_data_in_leaf": 100, "feature_fraction": 0.4, "bagging_fraction": 0.8},
    {"learning_rate": 0.02, "num_leaves": 255, "min_data_in_leaf": 20, "feature_fraction": 0.3, "bagging_fraction": 0.7,
     "lambda_l2": 1.0},
    {"learning_rate": 0.02, "num_leaves": 1023, "min_data_in_leaf": 200, "feature_fraction": 0.4, "bagging_fraction": 0.8,
     "lambda_l2": 2.0},
]
MAX_ROUNDS = 6000


# ----------------------------------------------------------------------------- featurize

def _open_zip(name):
    from huggingface_hub import HfFileSystem
    return zipfile.ZipFile(HfFileSystem().open(f"{REPO}/{name}", "rb", block_size=16 * 1024 * 1024))


def _featurize_member(args):
    zname, member, out = args
    if os.path.exists(out):
        return out, None
    import shutil
    if shutil.disk_usage(os.path.dirname(out)).free < MIN_FREE:
        return out, "disk"
    X, y, kinds = [], [], []
    for attempt in range(5):
        try:
            z = _open_zip(zname)
            X, y, kinds = [], [], []
            with z.open(member) as f:
                for line in f:
                    d = json.loads(line)
                    if d.get("label") not in (0, 1):
                        continue
                    try:
                        X.append(np.asarray(ml_pe.vector(d), dtype=np.float32))
                    except (KeyError, TypeError, ValueError, IndexError):
                        continue
                    y.append(d["label"])
                    kinds.append(d.get("file_type") or "?")
            break
        except Exception as e:  # network hiccup: start this week again
            if attempt == 4:
                return out, f"{type(e).__name__}: {e}"
            time.sleep(30 * (attempt + 1))
    X = np.stack(X) if X else np.zeros((0, DIM), np.float32)
    y, kinds = np.asarray(y, np.int8), np.asarray(kinds)
    keep = _sample(len(y), out)
    if keep is not None:
        X, y, kinds = X[keep], y[keep], kinds[keep]
    _save(out, X, y, kinds)
    return out, None


def _save(out, X, y, kinds):
    tmp = out + ".tmp.npz"
    np.savez_compressed(tmp, X=X, y=y, kind=kinds)
    os.replace(tmp, out)


def _resample_existing(data):
    """Bring weeks featurized before WEEK_CAP existed down to the cap."""
    for name in sorted(os.listdir(data)):
        if not name.endswith(".npz") or ".tmp" in name:
            continue
        path = os.path.join(data, name)
        with np.load(path) as d:
            keep = _sample(len(d["y"]), path)
            if keep is None:
                continue
            X, y, kinds = d["X"][keep], d["y"][keep], d["kind"][keep]
        _save(path, X, y, kinds)
        print(f"resampled {name} to {len(y)} rows ({os.path.getsize(path) / 1e6:.0f} MB)", flush=True)


def featurize(data, workers):
    os.makedirs(data, exist_ok=True)
    _resample_existing(data)
    jobs = []
    for split, zips in (("train", TRAIN_ZIPS), ("test", TEST_ZIPS), ("challenge", CHALLENGE_ZIPS)):
        for zname in zips:
            members = sorted(m for m in _open_zip(zname).namelist() if m.endswith(".jsonl"))
            for i, m in enumerate(members):
                out = os.path.join(data, f"{split}__{zname[:-4]}__{i:02d}.npz")
                jobs.append((zname, m, out))
    print(f"{len(jobs)} weekly files", flush=True)
    with ProcessPoolExecutor(workers) as ex:
        for out, err in ex.map(_featurize_member, jobs):
            if err == "disk":
                raise SystemExit(f"stopping: less than {MIN_FREE >> 30} GB free")
            if err:
                print(f"FAILED {os.path.basename(out)}: {err}", flush=True)
            else:
                print(f"ok {os.path.basename(out)} ({os.path.getsize(out) / 1e6:.0f} MB)", flush=True)


# ----------------------------------------------------------------------------- train

def files(data, split):
    return sorted(os.path.join(data, f) for f in os.listdir(data) if f.startswith(split + "__") and f.endswith(".npz")
                  and ".tmp" not in f)


class NpzSeq(lgb.Sequence):
    """lgb.Sequence over one weekly file, loaded lazily and kept only while LightGBM reads it."""
    batch_size = 4096

    def __init__(self, path):
        self.path = path
        with np.load(path) as d:
            self.n = len(d["y"])
        self._X = None

    def _x(self):
        if self._X is None:
            with np.load(self.path) as d:
                self._X = d["X"]
        return self._X

    def __len__(self):
        return self.n

    def __getitem__(self, idx):
        out = np.asarray(self._x()[idx], dtype=np.float64)   # LightGBM's sampler needs doubles (values stay float32-exact)
        if isinstance(idx, slice) and (idx.stop or 0) >= self.n:
            self._X = None  # done with this file
        return out


def labels(paths):
    ys, ks = [], []
    for p in paths:
        with np.load(p) as d:
            ys.append(d["y"]), ks.append(d["kind"])
    return np.concatenate(ys), np.concatenate(ks)


def predict(booster, paths, it=None):
    out = []
    for p in paths:
        with np.load(p) as d:
            if len(d["y"]):
                out.append(booster.predict(d["X"], num_iteration=it))
    return np.concatenate(out)


def threshold_at_fpr(y, s, fpr):
    neg = np.sort(s[y == 0])
    return float(neg[min(len(neg) - 1, int(np.ceil((1 - fpr) * len(neg))))])


def report(y, s, kinds, thr):
    from sklearn.metrics import roc_auc_score
    r = {"auc": round(float(roc_auc_score(y, s)), 5), "n": int(len(y)),
         "detection_rate": round(float((s[y == 1] > thr).mean()), 4),
         "false_positive_rate": round(float((s[y == 0] > thr).mean()), 5), "per_type": {}}
    for k in sorted(set(kinds)):
        m = kinds == k
        if len(set(y[m])) == 2:
            r["per_type"][str(k)] = {"auc": round(float(roc_auc_score(y[m], s[m])), 5), "n": int(m.sum()),
                                     "detection_rate": round(float((s[m][y[m] == 1] > thr).mean()), 4),
                                     "false_positive_rate": round(float((s[m][y[m] == 0] > thr).mean()), 5)}
        elif m.any():
            r["per_type"][str(k)] = {"n": int(m.sum()), "detection_rate": round(float((s[m] > thr).mean()), 4)}
    return r


def export(booster, threshold, meta, it):
    dump = booster.dump_model(num_iteration=it)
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
            left, right = walk(n["left_child"]), walk(n["right_child"])
            nodes[idx] = [n["split_feature"], float(n["threshold"]), left, right, 0.0]
            return idx

        walk(t["tree_structure"])
        trees.append(nodes)
    return {"format": 2, "dim": DIM, "features": "ember2024-v3-noauth", "threshold": threshold, "meta": meta,
            "trees": trees}


def train(data, out, threads):
    os.makedirs(out, exist_ok=True)
    tr = files(data, "train")
    # hold out each type's last two weekly files for early stopping and model selection
    by_type = {}
    for p in tr:
        by_type.setdefault(p.split("__")[1], []).append(p)
    val = [p for ps in by_type.values() for p in ps[-2:]]
    fit = [p for p in tr if p not in val]
    y_fit, _ = labels(fit)
    y_val, k_val = labels(val)
    print(f"fit {len(y_fit)} rows in {len(fit)} files, validation {len(y_val)} rows", flush=True)

    bin_path = os.path.join(out, "fit.bin")
    if not os.path.exists(bin_path):
        ds = lgb.Dataset([NpzSeq(p) for p in fit], label=y_fit, params={"max_bin": 255, "verbose": -1})
        ds.save_binary(bin_path)   # binning 2.5M x 2560 is slow; do it once for the whole search
        del ds
    dfit = lgb.Dataset(bin_path, params={"verbose": -1})
    dval = lgb.Dataset([NpzSeq(p) for p in val], label=y_val, reference=dfit)

    log = os.path.join(out, "search.jsonl")
    done = {}
    if os.path.exists(log):
        for line in open(log):
            r = json.loads(line)
            done[r["config"]] = r
    for i, cfg in enumerate(CONFIGS):
        key = json.dumps(cfg, sort_keys=True)
        if key in done:
            continue
        params = {"objective": "binary", "metric": "auc", "num_threads": threads, "verbose": -1,
                  "bagging_freq": 1, "seed": 7, **cfg}
        t0 = time.time()
        b = lgb.train(params, dfit, num_boost_round=MAX_ROUNDS, valid_sets=[dval],
                      callbacks=[lgb.early_stopping(200, verbose=False), lgb.log_evaluation(250)])
        it = b.best_iteration or MAX_ROUNDS
        s = b.predict(np.concatenate([NpzSeq(p)._x() for p in val]), num_iteration=it)
        thr = threshold_at_fpr(y_val, s, 0.01)
        r = {"config": key, "index": i, "rounds": it, "minutes": round((time.time() - t0) / 60, 1),
             "val": report(y_val, s, k_val, thr),
             "val_dr_at_0.1pct": round(float((s[y_val == 1] > threshold_at_fpr(y_val, s, 0.001)).mean()), 4)}
        b.save_model(os.path.join(out, f"cfg{i}.lgb"), num_iteration=it)
        with open(log, "a") as f:
            f.write(json.dumps(r) + "\n")
        done[key] = r
        print(json.dumps(r), flush=True)

    # pick on the held-out weeks only: detection at 1% FPR, then AUC
    best = max(done.values(), key=lambda r: (r["val"]["detection_rate"], r["val"]["auc"]))
    b = lgb.Booster(model_file=os.path.join(out, f"cfg{best['index']}.lgb"))
    s_val = b.predict(np.concatenate([NpzSeq(p)._x() for p in val]))
    thr = threshold_at_fpr(y_val, s_val, 0.01)
    te = files(data, "test")
    y_te, k_te = labels(te)
    s_te = predict(b, te)
    meta = {"dataset": "EMBER2024", "model": "v2", "trained": time.strftime("%Y-%m-%d"),
            "train_rows": int(len(y_fit)), "validation_rows": int(len(y_val)), "test_rows": int(len(y_te)),
            "config": json.loads(best["config"]), "rounds": best["rounds"], "fpr_target": 0.01,
            "test": report(y_te, s_te, k_te, thr)}
    meta["test_auc"] = meta["test"]["auc"]
    meta["detection_rate_at_threshold"] = meta["test"]["detection_rate"]
    ch = files(data, "challenge")
    if ch:
        y_ch, k_ch = labels(ch)
        s_ch = predict(b, ch)
        meta["challenge"] = {"n": int(len(y_ch)), "detection_rate": round(float((s_ch[y_ch == 1] > thr).mean()), 4)}
    model = export(b, thr, meta, None)
    # the agent evaluates trees in pure Python; make sure it agrees with LightGBM
    from falconcore_agent.ml import TreeModel
    tm = TreeModel(model)
    with np.load(te[0]) as d:
        Xs = d["X"][:500]
    meta["evaluator_max_diff"] = float(max(abs(tm.predict(list(map(float, x))) - p)
                                           for x, p in zip(Xs, b.predict(Xs))))
    with gzip.open(os.path.join(out, "file_model_v2.json.gz"), "wt") as f:
        json.dump(model, f, separators=(",", ":"))
    with open(os.path.join(out, "metrics.json"), "w") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps(meta, indent=1), flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["featurize", "train", "all"])
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=5)
    ap.add_argument("--threads", type=int, default=6)
    a = ap.parse_args()
    if a.step in ("featurize", "all"):
        featurize(a.data, a.workers)
    if a.step in ("train", "all"):
        train(a.data, a.out, a.threads)


if __name__ == "__main__":
    main()
