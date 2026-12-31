#!/usr/bin/env python3
"""Train and export a compact Isolation Forest for CanSat telemetry."""

import argparse
import csv
import math
import os
import struct
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from telemetry_anomaly import FEATURES, MODEL_HEADER, MODEL_MAGIC, MODEL_VERSION, TREE_HEADER, TREE_NODE
from telemetry_integrity import decode_hex_key, verify_hmac_sha256

FEATURE_COLUMNS = {
    "temperature": "Temp(C)",
    "pressure": "Pressure(hPa)",
    "altitude_bmp": "Altitude_BMP(m)",
    "ax": "Accel_X(g)",
    "ay": "Accel_Y(g)",
    "az": "Accel_Z(g)",
    "gx": "Gyro_X(deg/s)",
    "gy": "Gyro_Y(deg/s)",
    "gz": "Gyro_Z(deg/s)",
}
MIN_TRAINING_ROWS = 32


def load_training_rows(csv_path, hmac_key=None):
    """Load sensor vectors and verify signed input logs when present."""
    with open(csv_path, "r", encoding="utf-8-sig", newline="") as log_file:
        reader = csv.reader(log_file)
        try:
            header = next(reader)
        except StopIteration:
            raise ValueError("Training CSV is empty")

        missing_columns = [
            FEATURE_COLUMNS[feature]
            for feature in FEATURES
            if FEATURE_COLUMNS[feature] not in header
        ]
        if missing_columns:
            raise ValueError("Training CSV is missing sensor columns: " + ", ".join(missing_columns))

        feature_indices = [header.index(FEATURE_COLUMNS[feature]) for feature in FEATURES]
        signature_index = header.index("HMAC_SHA256") if "HMAC_SHA256" in header else None
        if signature_index is not None:
            if signature_index != len(header) - 1:
                raise ValueError("HMAC_SHA256 must be the final CSV column")
            if hmac_key is None:
                raise ValueError("Set CANSAT_HMAC_KEY to verify this signed training log")

        vectors = []
        for line_number, row in enumerate(reader, start=2):
            if len(row) != len(header):
                raise ValueError("Unexpected column count on CSV line " + str(line_number))
            if signature_index is not None and not verify_hmac_sha256(
                hmac_key, ",".join(row[:-1]).encode("utf-8"), row[signature_index]
            ):
                raise ValueError("HMAC verification failed on CSV line " + str(line_number))

            try:
                vector = [float(row[index]) for index in feature_indices]
            except ValueError:
                raise ValueError("Invalid sensor value on CSV line " + str(line_number))
            if any(not math.isfinite(value) for value in vector):
                raise ValueError("Non-finite sensor value on CSV line " + str(line_number))
            vectors.append(vector)

    if len(vectors) < MIN_TRAINING_ROWS:
        raise ValueError(
            "Need at least " + str(MIN_TRAINING_ROWS) +
            " clean sensor rows; use representative normal flight data"
        )
    return vectors


def _average_path_length(sample_count):
    if sample_count <= 1:
        return 0.0
    if sample_count == 2:
        return 1.0
    return 2.0 * (math.log(sample_count - 1) + 0.5772156649) - (
        2.0 * (sample_count - 1) / sample_count
    )


def export_model(model, output_path):
    """Write sklearn's fitted trees in the compact format read by the Pico."""
    max_samples = int(model.max_samples_)
    tree_count = len(model.estimators_)
    threshold = -float(model.offset_)
    normalizer = _average_path_length(max_samples)

    with open(output_path, "wb") as model_file:
        model_file.write(struct.pack(
            MODEL_HEADER,
            MODEL_MAGIC,
            MODEL_VERSION,
            tree_count,
            max_samples,
            threshold,
            normalizer,
        ))

        for estimator in model.estimators_:
            tree = estimator.tree_
            model_file.write(struct.pack(TREE_HEADER, tree.node_count))
            for node_index in range(tree.node_count):
                feature = int(tree.feature[node_index])
                if feature < 0:
                    packed_node = (-1, 0.0, 0xFFFF, 0xFFFF, int(tree.n_node_samples[node_index]))
                else:
                    packed_node = (
                        feature,
                        float(tree.threshold[node_index]),
                        int(tree.children_left[node_index]),
                        int(tree.children_right[node_index]),
                        0,
                    )
                model_file.write(struct.pack(TREE_NODE, *packed_node))


def train_model(csv_path, output_path, contamination=0.02, n_estimators=16, hmac_key=None):
    if not 0.0 < contamination <= 0.5:
        raise ValueError("contamination must be greater than zero and at most 0.5")
    if not 1 <= n_estimators <= 255:
        raise ValueError("n_estimators must be between 1 and 255")

    from sklearn.ensemble import IsolationForest

    vectors = load_training_rows(csv_path, hmac_key=hmac_key)
    model = IsolationForest(
        n_estimators=n_estimators,
        max_samples=min(32, len(vectors)),
        contamination=contamination,
        random_state=42,
        n_jobs=1,
    )
    model.fit(vectors)
    export_model(model, output_path)
    return model, len(vectors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", help="normal telemetry CSV used to train the detector")
    parser.add_argument("--output", default="anomaly_model.bin", help="model file to create")
    parser.add_argument("--contamination", type=float, default=0.02)
    parser.add_argument("--trees", type=int, default=16)
    args = parser.parse_args()

    try:
        hmac_key = None
        if os.environ.get("CANSAT_HMAC_KEY"):
            hmac_key = decode_hex_key(os.environ["CANSAT_HMAC_KEY"])
        model, row_count = train_model(
            args.csv_path,
            args.output,
            contamination=args.contamination,
            n_estimators=args.trees,
            hmac_key=hmac_key,
        )
    except (OSError, ValueError, ImportError) as error:
        print("Model training failed:", error, file=sys.stderr)
        return 1

    print("Trained Isolation Forest from", row_count, "telemetry rows")
    print("Contamination:", args.contamination)
    print("Tree count:", len(model.estimators_))
    print("Model saved to:", args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
