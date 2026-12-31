"""Compact Isolation Forest inference for the CanSat's MicroPython firmware."""

import math

try:
    import ustruct as struct
except ImportError:
    import struct

FEATURES = (
    "temperature",
    "pressure",
    "altitude_bmp",
    "ax",
    "ay",
    "az",
    "gx",
    "gy",
    "gz",
)

MODEL_HEADER = ">4sBBHff"
TREE_HEADER = ">H"
TREE_NODE = ">bfHHH"
MODEL_MAGIC = b"IFST"
MODEL_VERSION = 1
MAX_MODEL_BYTES = 65536


def _average_path_length(sample_count):
    if sample_count <= 1:
        return 0.0
    if sample_count == 2:
        return 1.0
    return 2.0 * (math.log(sample_count - 1) + 0.5772156649) - (
        2.0 * (sample_count - 1) / sample_count
    )


class IsolationForestDetector:
    def __init__(self, model_path="/anomaly_model.bin"):
        with open(model_path, "rb") as model_file:
            self.model_data = model_file.read(MAX_MODEL_BYTES + 1)

        if len(self.model_data) > MAX_MODEL_BYTES:
            raise ValueError("Isolation Forest model exceeds the Pico size limit")

        header_size = struct.calcsize(MODEL_HEADER)
        if len(self.model_data) < header_size:
            raise ValueError("Isolation Forest model is truncated")

        magic, version, tree_count, max_samples, self.threshold, self.normalizer = (
            struct.unpack_from(MODEL_HEADER, self.model_data, 0)
        )
        if magic != MODEL_MAGIC or version != MODEL_VERSION:
            raise ValueError("Unsupported Isolation Forest model format")
        if (
            tree_count == 0
            or max_samples < 2
            or not 0.0 < self.normalizer < 100.0
            or not 0.0 < self.threshold < 1.0
        ):
            raise ValueError("Invalid Isolation Forest model metadata")

        self.tree_offsets = []
        self.tree_node_counts = []
        offset = header_size
        tree_header_size = struct.calcsize(TREE_HEADER)
        node_size = struct.calcsize(TREE_NODE)

        for _ in range(tree_count):
            if offset + tree_header_size > len(self.model_data):
                raise ValueError("Isolation Forest tree header is truncated")
            node_count, = struct.unpack_from(TREE_HEADER, self.model_data, offset)
            offset += tree_header_size
            if node_count == 0 or offset + node_count * node_size > len(self.model_data):
                raise ValueError("Isolation Forest tree data is truncated")

            self.tree_offsets.append(offset)
            self.tree_node_counts.append(node_count)
            for node_index in range(node_count):
                feature, _, left, right, _ = struct.unpack_from(
                    TREE_NODE, self.model_data, offset + node_index * node_size
                )
                if feature == -1:
                    continue
                if feature < 0 or feature >= len(FEATURES):
                    raise ValueError("Isolation Forest tree uses an invalid feature")
                if left >= node_count or right >= node_count:
                    raise ValueError("Isolation Forest tree uses an invalid child node")
            offset += node_count * node_size

        if offset != len(self.model_data):
            raise ValueError("Isolation Forest model has unexpected trailing data")

        self.tree_count = tree_count
        self.node_size = node_size

    def update(self, readings):
        """Return the Isolation Forest score for one complete sensor vector."""
        for feature in FEATURES:
            if feature not in readings:
                return {
                    "ready": False,
                    "anomaly": False,
                    "score": 0.0,
                    "sensors": [],
                }

        values = []
        for feature in FEATURES:
            value = float(readings[feature])
            if value != value or value == float("inf") or value == float("-inf"):
                raise ValueError("sensor readings must be finite numbers")
            values.append(value)
        total_path_length = 0.0

        for tree_index in range(self.tree_count):
            offset = self.tree_offsets[tree_index]
            node_count = self.tree_node_counts[tree_index]
            node_index = 0
            depth = 0

            for _ in range(node_count):
                feature, split, left, right, leaf_samples = struct.unpack_from(
                    TREE_NODE, self.model_data, offset + node_index * self.node_size
                )
                if feature == -1:
                    depth += _average_path_length(leaf_samples)
                    break

                node_index = left if values[feature] <= split else right
                depth += 1
            else:
                raise ValueError("Invalid Isolation Forest tree path")

            total_path_length += depth

        average_path_length = total_path_length / self.tree_count
        score = 2.0 ** (-average_path_length / self.normalizer)
        anomalous = score > self.threshold
        return {
            "ready": True,
            "anomaly": anomalous,
            "score": score,
            "sensors": ["sensor_vector"] if anomalous else [],
        }
