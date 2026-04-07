"""
Machine learning-based anomaly detection engine using isolation forests and one-class SVM.
Provides behavioral anomaly detection with adaptive thresholds.
"""

import numpy as np
from datetime import datetime
from typing import Dict, List, Tuple, Any
from dataclasses import dataclass
import logging


@dataclass
class AnomalyRecord:
    """Anomaly detection record"""
    timestamp: str
    data_point: Dict[str, float]
    anomaly_score: float
    is_anomaly: bool
    detection_method: str
    confidence: float


class IsolationForest:
    """Simplified Isolation Forest for anomaly detection"""
    
    def __init__(self, n_trees: int = 100, max_depth: int = 10):
        self.n_trees = n_trees
        self.max_depth = max_depth
        self.trees = []
        self.threshold = 0.5
        
    def fit(self, X: np.ndarray) -> None:
        """Fit isolation forest
        
        Args:
            X: Training data
        """
        n_samples = X.shape[0]
        for _ in range(self.n_trees):
            tree = self._build_tree(X, 0)
            self.trees.append(tree)
    
    def _build_tree(self, X: np.ndarray, depth: int) -> Dict:
        """Build isolation tree
        
        Args:
            X: Data samples
            depth: Current tree depth
            
        Returns:
            Tree structure
        """
        if depth >= self.max_depth or len(X) <= 1:
            return {"type": "leaf", "samples": len(X)}
        
        n_features = X.shape[1]
        feature = np.random.randint(0, n_features)
        value = np.random.uniform(X[:, feature].min(), X[:, feature].max())
        
        mask = X[:, feature] < value
        left = self._build_tree(X[mask], depth + 1)
        right = self._build_tree(X[~mask], depth + 1)
        
        return {"type": "split", "feature": feature, "value": value, "left": left, "right": right}
    
    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict anomalies
        
        Args:
            X: Test data
            
        Returns:
            Anomaly predictions
        """
        scores = np.zeros(len(X))
        for tree in self.trees:
            for i, sample in enumerate(X):
                scores[i] += self._path_length(sample, tree)
        
        scores = scores / len(self.trees)
        normalized_scores = 2 ** (-scores / np.log2(len(X)))
        
        return (normalized_scores > self.threshold).astype(int)
    
    def _path_length(self, sample: np.ndarray, node: Dict) -> float:
        """Calculate path length in tree
        
        Args:
            sample: Single sample
            node: Tree node
            
        Returns:
            Path length
        """
        if node["type"] == "leaf":
            return 0.0
        
        feature = node["feature"]
        if sample[feature] < node["value"]:
            return 1.0 + self._path_length(sample, node["left"])
        else:
            return 1.0 + self._path_length(sample, node["right"])


class OneClassSVM:
    """Simplified One-Class SVM for anomaly detection"""
    
    def __init__(self, nu: float = 0.05, kernel: str = "rbf", gamma: float = 0.1):
        self.nu = nu
        self.kernel = kernel
        self.gamma = gamma
        self.threshold = 0.5
        self.support_vectors = None
        
    def fit(self, X: np.ndarray) -> None:
        """Fit one-class SVM
        
        Args:
            X: Training data
        """
        self.support_vectors = X
    
    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict anomalies
        
        Args:
            X: Test data
            
        Returns:
            Anomaly predictions
        """
        distances = np.zeros(len(X))
        for i, sample in enumerate(X):
            distances[i] = self._calculate_distance(sample)
        
        normalized_distances = (distances - distances.min()) / (distances.max() - distances.min() + 1e-8)
        return (normalized_distances > self.threshold).astype(int)
    
    def _calculate_distance(self, sample: np.ndarray) -> float:
        """Calculate distance to support vectors
        
        Args:
            sample: Single sample
            
        Returns:
            Distance value
        """
        if self.kernel == "rbf":
            differences = self.support_vectors - sample
            distances = np.exp(-self.gamma * np.sum(differences ** 2, axis=1))
            return np.mean(distances)
        else:
            return np.linalg.norm(self.support_vectors - sample, axis=1).min()


class MLAnomalyDetector:
    """Machine learning-based anomaly detection engine"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.isolation_forest = IsolationForest(n_trees=50, max_depth=8)
        self.one_class_svm = OneClassSVM(nu=0.05, gamma=0.1)
        self.anomaly_history = []
        self.adaptive_threshold = 0.5
        self.is_trained = False
        
    def train(self, training_data: List[Dict[str, float]]) -> None:
        """Train anomaly detection models
        
        Args:
            training_data: List of feature dictionaries
        """
        if not training_data:
            return
        
        # Convert to numpy array
        feature_keys = list(training_data[0].keys())
        X = np.array([[d.get(k, 0) for k in feature_keys] for d in training_data])
        
        # Normalize data
        X = (X - X.mean(axis=0)) / (X.std(axis=0) + 1e-8)
        
        # Train models
        self.isolation_forest.fit(X)
        self.one_class_svm.fit(X)
        self.is_trained = True
    
    def detect_anomalies(self, data_points: List[Dict[str, float]]) -> Tuple[List[AnomalyRecord], float]:
        """Detect anomalies in data points
        
        Args:
            data_points: List of feature dictionaries
            
        Returns:
            Tuple of (anomaly_records, aggregate_anomaly_score)
        """
        if not self.is_trained:
            self._train_default_model()
        
        results = []
        anomaly_scores = []
        
        for data_point in data_points:
            feature_keys = list(data_point.keys())
            X = np.array([list(data_point.values())])
            X = (X - X.mean()) / (X.std() + 1e-8)
            
            # Ensemble prediction
            if_pred = self.isolation_forest.predict(X)
            svm_pred = self.one_class_svm.predict(X)
            
            is_anomaly = bool((if_pred[0] + svm_pred[0]) > 1)
            confidence = (if_pred[0] + svm_pred[0]) / 2.0
            
            record = AnomalyRecord(
                timestamp=datetime.utcnow().isoformat(),
                data_point=data_point,
                anomaly_score=confidence,
                is_anomaly=is_anomaly,
                detection_method="ensemble",
                confidence=confidence
            )
            results.append(record)
            anomaly_scores.append(confidence)
            self.anomaly_history.append(record)
        
        aggregate_score = np.mean(anomaly_scores) if anomaly_scores else 0.0
        return results, aggregate_score
    
    def _train_default_model(self) -> None:
        """Train with default sample data"""
        default_data = [
            {"cpu_usage": 0.3, "memory_usage": 0.4, "disk_io": 0.2},
            {"cpu_usage": 0.35, "memory_usage": 0.45, "disk_io": 0.25},
            {"cpu_usage": 0.32, "memory_usage": 0.42, "disk_io": 0.23},
            {"cpu_usage": 0.38, "memory_usage": 0.48, "disk_io": 0.28},
        ]
        self.train(default_data)
    
    def get_adaptive_threshold(self) -> float:
        """Get adaptive anomaly threshold
        
        Returns:
            Adaptive threshold value
        """
        if not self.anomaly_history:
            return self.adaptive_threshold
        
        scores = [a.anomaly_score for a in self.anomaly_history[-100:]]
        mean_score = np.mean(scores)
        std_score = np.std(scores)
        
        self.adaptive_threshold = mean_score + 2 * std_score
        return min(max(self.adaptive_threshold, 0.3), 0.9)
    
    def update_threshold(self, new_threshold: float) -> None:
        """Update anomaly detection threshold
        
        Args:
            new_threshold: New threshold value
        """
        self.adaptive_threshold = max(0.0, min(1.0, new_threshold))
        self.isolation_forest.threshold = self.adaptive_threshold
        self.one_class_svm.threshold = self.adaptive_threshold
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get anomaly detection statistics
        
        Returns:
            Statistics dictionary
        """
        if not self.anomaly_history:
            return {"total_records": 0, "anomalies_detected": 0, "anomaly_rate": 0.0}
        
        total = len(self.anomaly_history)
        anomalies = sum(1 for a in self.anomaly_history if a.is_anomaly)
        
        return {
            "total_records": total,
            "anomalies_detected": anomalies,
            "anomaly_rate": anomalies / total if total > 0 else 0.0,
            "current_threshold": self.adaptive_threshold,
            "avg_anomaly_score": np.mean([a.anomaly_score for a in self.anomaly_history]),
            "statistics_timestamp": datetime.utcnow().isoformat()
        }
    
    def batch_detect(self, records: List[Dict[str, float]]) -> Dict[str, Any]:
        """Batch anomaly detection
        
        Args:
            records: List of record dictionaries
            
        Returns:
            Batch detection results
        """
        results, score = self.detect_anomalies(records)
        
        return {
            "total_records": len(records),
            "anomalies_detected": sum(1 for r in results if r.is_anomaly),
            "aggregate_anomaly_score": score,
            "detection_results": [
                {
                    "timestamp": r.timestamp,
                    "is_anomaly": r.is_anomaly,
                    "confidence": r.confidence,
                    "detection_method": r.detection_method
                }
                for r in results
            ],
            "batch_timestamp": datetime.utcnow().isoformat()
        }
