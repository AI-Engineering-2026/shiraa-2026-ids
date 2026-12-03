"""V7 LOFO train-only fold preprocessing; research adaptation of frozen V6.

No network access, no alteration of V6/X4 artifacts, and no model training here.
This module expects the V6 notebook's verified globals (DAY_FILES, meta, etc.).
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import numpy as np
import pyarrow.parquet as pq


def _file_sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as stream:
        for piece in iter(lambda: stream.read(4*1024*1024), b''):
            h.update(piece)
    return h.hexdigest()


def _digest(data):
    return hashlib.sha256(np.ascontiguousarray(data).tobytes()).hexdigest()


def _raw_batches(path, columns, size=100_000):
    pf = pq.ParquetFile(path)
    missing = sorted(set(columns) - set(pf.schema_arrow.names))
    if missing:
        raise RuntimeError(f"Missing raw columns in {path}: {missing}")
    offset = 0
    for batch in pf.iter_batches(columns=columns, batch_size=size):
        arr = batch.to_pandas()[columns].to_numpy(dtype=np.float64, na_value=np.nan)
        yield offset, arr
        offset += len(arr)


def _slog(arr):
    return np.sign(arr) * np.log1p(np.abs(arr))


def prepare_fold(name, *, old_fold, day_files, day_lo, day_hi, row_family,
                 original_features, original_dropped, out_root, original_x,
                 original_meta, orig_seg, std_epsilon=1e-8, fold_norm_floor=0.01,
                 seed_base=20261102):
    """Prepare one fold's entire feature matrix using only eligible training rows.

    Raw rows must correspond EXACTLY to the frozen V6 meta/array row ordering.
    Calling code must independently validate day ordering, family IDs and cohort
    hashes against frozen V6 BEFORE running. Returns a memmapped X and metadata.
    """
    root = Path(out_root) / 'fold_preprocessing' / name
    root.mkdir(parents=True, exist_ok=True)
    raw_columns = list(dict.fromkeys(list(original_features) + list(original_dropped)))
    train_days = set(int(x) for x in old_fold['train_days'])
    held = np.asarray(old_fold['held'])
    totals = [np.zeros(len(raw_columns), dtype=np.float64) for _ in range(3)]
    train_selected = 0
    for day_i in sorted(train_days):
        nread = 0
        for off, raw in _raw_batches(day_files[day_i], raw_columns):
            g = int(day_lo[day_i]) + off + np.arange(len(raw))
            allowed = ~np.isin(row_family[g], held)
            sl = _slog(raw[allowed]); finite = np.isfinite(sl)
            z = np.where(finite, sl, 0.0)
            totals[0] += finite.sum(0)
            totals[1] += z.sum(0)
            totals[2] += (z*z).sum(0)
            train_selected += int(allowed.sum())
            nread += len(raw)
        if nread != int(day_hi[day_i] - day_lo[day_i]):
            raise RuntimeError(f'Raw row mismatch for training day {day_i}')
    if not train_selected:
        raise RuntimeError('No permitted train rows')
    counts, sums, squares = totals
    mean = np.divide(sums, counts, out=np.zeros_like(sums), where=counts>0)
    var = np.maximum(np.divide(squares, counts, out=np.zeros_like(squares), where=counts>0) - mean**2, 0.)
    std = np.sqrt(var)
    keep = (counts > 0) & (std > std_epsilon)
    if not keep.any():
        raise RuntimeError('All features constant/missing on training rows')
    names = [raw_columns[i] for i in np.flatnonzero(keep)]
    idx = np.flatnonzero(keep)
    fmu = mean[idx].astype(np.float32)
    fsd = std[idx].astype(np.float32)
    nrows = len(original_meta['day'])
    x_path = root / 'X_fold.npy'
    contract_path = root / 'preprocessor.json'
    if x_path.exists() or contract_path.exists():
        raise RuntimeError(f'Existing fold preprocessing output at {root}; refusing overwrite')
    xf = np.lib.format.open_memmap(x_path, mode='w+', dtype='float16', shape=(nrows, len(idx)))
    processed = 0
    for di, path in enumerate(day_files):
        off_end = 0
        for off, raw in _raw_batches(path, raw_columns):
            z = (_slog(raw[:, idx].astype(np.float32)) - fmu) / fsd
            z = np.clip(z, -8., 8.).astype('float16')
            a = int(day_lo[di]) + off
            xf[a:a+len(z)] = z
            processed += len(z)
            off_end = off + len(z)
        if off_end != int(day_hi[di] - day_lo[di]):
            raise RuntimeError(f'Raw row mismatch for day {di}')
    xf.flush()
    if processed != nrows:
        raise RuntimeError('Processed row count mismatch')
    # V6's second-stage fold-normalisation: same train-row sampling RNG/size.
    ds = original_meta['day']
    eligible = np.flatnonzero(np.isin(ds, list(train_days)) & ~np.isin(row_family, held))
    ki = list(sorted(train_days))
    # Caller sets original LOFO index explicitly; avoid relying on sorted day positions.
    smp_index = int(old_fold['_fold_index'])
    rng = np.random.default_rng([seed_base, 500+smp_index])
    smp = np.sort(rng.choice(eligible, min(1_000_000, len(eligible)), replace=False))
    zsample = np.asarray(xf[smp]).astype(np.float32)
    with np.errstate(all='ignore'):
        mu2 = np.nanmean(zsample, axis=0).astype('float32')
        sd2 = np.nanstd(zsample, axis=0).astype('float32')
    mu2 = np.nan_to_num(mu2)
    sd2 = np.where(np.isfinite(sd2) & (sd2 > 1e-6), sd2, 1.).astype(np.float32)
    sd_effective = np.where(sd2 < fold_norm_floor, 1., sd2).astype(np.float32)
    # Prove training-only origin and write traceable artifact.
    metadata = {
        'fold':name, 'feature_names_ordered':names, 'feature_count':len(names),
        'dropped_feature_names':[raw_columns[i] for i in np.flatnonzero(~keep)],
        'train_day_ids':sorted(train_days), 'held_out_family_ids':held.astype(int).tolist(),
        'fit_row_count':train_selected,'fit_row_indices_sha256':_digest(eligible.astype(np.int64)),
        'second_scaler_sample_row_indices_sha256':_digest(smp.astype(np.int64)),
        'fit_counts':counts[idx].astype(int).tolist(),
        'fit_mean':fmu.astype(float).tolist(), 'fit_std':fsd.astype(float).tolist(),
        'fold_mu':mu2.astype(float).tolist(), 'fold_sd':sd2.astype(float).tolist(),
        'fold_sd_effective':sd_effective.astype(float).tolist(),
        'preprocessing':'slog -> (value-train_mu)/train_sd -> clip(-8,+8) -> float16; then sampled train-only fold normalization',
        'missing':'NaNs preserved until V6 build_batch',
        'row_count':processed,
        'x_file_sha256':_file_sha(x_path),
    }
    contract_path.write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding='utf-8')
    return xf, metadata, mu2, sd2
