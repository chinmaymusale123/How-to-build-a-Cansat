import csv
import math
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))
from telemetry_anomaly import FEATURES, IsolationForestDetector
from telemetry_integrity import hmac_sha256
from train_anomaly_model import FEATURE_COLUMNS, load_training_rows, train_model


def nominal_vector(index):
    wave = math.sin(index * 0.17)
    return [
        22.0 + 0.2 * wave,
        1000.0 + 0.5 * wave,
        120.0 + 2.0 * wave,
        0.02 * wave,
        0.03 * wave,
        1.0 + 0.02 * wave,
        1.0 + 0.2 * wave,
        -1.0 + 0.2 * wave,
        0.1 * wave,
    ]


class TestIsolationForestModel(unittest.TestCase):
    def setUp(self):
        self.csv_file = tempfile.NamedTemporaryFile(mode="w", newline="", delete=False, suffix=".csv")
        self.model_file = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        self.model_file.close()

    def tearDown(self):
        for path in (self.csv_file.name, self.model_file.name):
            if os.path.exists(path):
                os.remove(path)

    def write_log(self, signed=False, key=None):
        columns = [FEATURE_COLUMNS[feature] for feature in FEATURES]
        if signed:
            columns.append("HMAC_SHA256")
        writer = csv.writer(self.csv_file)
        writer.writerow(columns)
        for index in range(64):
            values = [str(value) for value in nominal_vector(index)]
            if signed:
                payload = ",".join(values)
                values.append(hmac_sha256(key, payload.encode("utf-8")))
            writer.writerow(values)
        self.csv_file.close()

    def test_trained_model_matches_sklearn_and_flags_extreme_vector(self):
        self.write_log()
        model, row_count = train_model(
            self.csv_file.name,
            self.model_file.name,
            contamination=0.05,
            n_estimators=16,
        )
        self.assertEqual(row_count, 64)

        detector = IsolationForestDetector(self.model_file.name)
        extreme = [1000.0, 2000.0, 5000.0, 100.0, -100.0, 50.0, 5000.0, -5000.0, 3000.0]
        for vector in [nominal_vector(index) for index in range(64)] + [extreme]:
            readings = dict(zip(FEATURES, vector))
            result = detector.update(readings)
            self.assertEqual(result["ready"], True)
            self.assertEqual(result["anomaly"], model.predict([vector])[0] == -1)

        self.assertTrue(detector.update(dict(zip(FEATURES, extreme)))["anomaly"])
        self.assertFalse(detector.update({"temperature": 20.0})["ready"])

    def test_signed_training_rows_are_verified(self):
        key = b"training-key"
        self.write_log(signed=True, key=key)
        self.assertEqual(len(load_training_rows(self.csv_file.name, hmac_key=key)), 64)

        with open(self.csv_file.name, "r", encoding="utf-8", newline="") as source:
            rows = list(csv.reader(source))
        rows[1][0] = str(float(rows[1][0]) + 1.0)
        tampered_path = self.csv_file.name + ".tampered"
        try:
            with open(tampered_path, "w", encoding="utf-8", newline="") as tampered:
                csv.writer(tampered).writerows(rows)
            with self.assertRaisesRegex(ValueError, "HMAC verification failed"):
                load_training_rows(tampered_path, hmac_key=key)
        finally:
            if os.path.exists(tampered_path):
                os.remove(tampered_path)


if __name__ == "__main__":
    unittest.main()
