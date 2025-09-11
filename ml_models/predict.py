"""
Machine learning inference module for cyber threat detection.
Implements Isolation Forest and Autoencoder models for anomaly detection.
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import os
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Union
import warnings
warnings.filterwarnings('ignore')


class IsolationForestDetector:
    """Isolation Forest-based anomaly detector for cyber threats."""
    
    def __init__(self, contamination: float = 0.1, random_state: int = 42):
        """
        Initialize Isolation Forest detector.
        
        Args:
            contamination: Expected proportion of anomalies in dataset
            random_state: Random seed for reproducibility
        """
        self.model = IsolationForest(
            contamination=contamination,
            random_state=random_state,
            n_estimators=100,
            max_samples='auto',
            bootstrap=False,
            n_jobs=-1
        )
        self.is_fitted = False
        self.feature_names = None
        self.training_stats = {}
    
    def fit(self, X: Union[pd.DataFrame, np.ndarray], feature_names: Optional[List[str]] = None):
        """
        Train the Isolation Forest model.
        
        Args:
            X: Training data
            feature_names: Names of features (optional)
        """
        if isinstance(X, pd.DataFrame):
            self.feature_names = X.columns.tolist()
            X = X.values
        elif feature_names:
            self.feature_names = feature_names
        
        # Handle missing values
        X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)
        
        # Fit the model
        self.model.fit(X)
        self.is_fitted = True
        
        # Store training statistics
        self.training_stats = {
            'n_samples': X.shape[0],
            'n_features': X.shape[1],
            'training_date': datetime.now(),
            'contamination': self.model.contamination
        }
        
        print(f"Isolation Forest trained on {X.shape[0]} samples with {X.shape[1]} features")
    
    def predict_anomaly_scores(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        """
        Predict anomaly scores for input data.
        
        Args:
            X: Input data for prediction
            
        Returns:
            Array of anomaly scores (higher = more anomalous)
        """
        if not self.is_fitted:
            raise ValueError("Model not fitted. Call fit() first.")
        
        if isinstance(X, pd.DataFrame):
            X = X.values
        
        # Handle missing values
        X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)
        
        # Get decision function scores (negative for anomalies)
        decision_scores = self.model.decision_function(X)
        
        # Convert to positive anomaly scores (0-1 range)
        # More negative decision scores = higher anomaly scores
        anomaly_scores = 1 / (1 + np.exp(decision_scores))
        
        return anomaly_scores
    
    def predict_anomalies(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        """
        Predict binary anomaly labels.
        
        Args:
            X: Input data for prediction
            
        Returns:
            Array of binary predictions (1 = anomaly, 0 = normal)
        """
        if not self.is_fitted:
            raise ValueError("Model not fitted. Call fit() first.")
        
        if isinstance(X, pd.DataFrame):
            X = X.values
        
        # Handle missing values
        X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)
        
        # Get predictions (-1 for anomaly, 1 for normal)
        predictions = self.model.predict(X)
        
        # Convert to binary (1 for anomaly, 0 for normal)
        return (predictions == -1).astype(int)


class AutoencoderDetector:
    """Autoencoder-based anomaly detector using neural networks."""
    
    def __init__(self, encoding_dim: int = 32, threshold_percentile: float = 95.0):
        """
        Initialize Autoencoder detector.
        
        Args:
            encoding_dim: Dimension of the encoded representation
            threshold_percentile: Percentile for anomaly threshold
        """
        self.encoding_dim = encoding_dim
        self.threshold_percentile = threshold_percentile
        self.encoder = None
        self.decoder = None
        self.autoencoder = None
        self.threshold = None
        self.is_fitted = False
        self.feature_names = None
        self.training_stats = {}
    
    def _build_autoencoder(self, input_dim: int):
        """Build autoencoder architecture."""
        # Using MLPRegressor as a simple autoencoder approximation
        # In production, consider using TensorFlow/PyTorch for better autoencoder implementation
        self.autoencoder = MLPRegressor(
            hidden_layer_sizes=(self.encoding_dim * 2, self.encoding_dim, self.encoding_dim * 2),
            activation='relu',
            solver='adam',
            max_iter=500,
            random_state=42,
            early_stopping=True,
            validation_fraction=0.1
        )
    
    def fit(self, X: Union[pd.DataFrame, np.ndarray], feature_names: Optional[List[str]] = None):
        """
        Train the Autoencoder model.
        
        Args:
            X: Training data
            feature_names: Names of features (optional)
        """
        if isinstance(X, pd.DataFrame):
            self.feature_names = X.columns.tolist()
            X = X.values
        elif feature_names:
            self.feature_names = feature_names
        
        # Handle missing values
        X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)
        
        # Build and train autoencoder
        self._build_autoencoder(X.shape[1])
        self.autoencoder.fit(X, X)  # Autoencoder learns to reconstruct input
        
        # Calculate reconstruction errors on training data
        reconstructed = self.autoencoder.predict(X)
        reconstruction_errors = np.mean(np.square(X - reconstructed), axis=1)
        
        # Set threshold based on percentile of training errors
        self.threshold = np.percentile(reconstruction_errors, self.threshold_percentile)
        self.is_fitted = True
        
        # Store training statistics
        self.training_stats = {
            'n_samples': X.shape[0],
            'n_features': X.shape[1],
            'training_date': datetime.now(),
            'threshold': self.threshold,
            'mean_reconstruction_error': np.mean(reconstruction_errors)
        }
        
        print(f"Autoencoder trained on {X.shape[0]} samples with {X.shape[1]} features")
        print(f"Anomaly threshold set to: {self.threshold:.4f}")
    
    def predict_anomaly_scores(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        """
        Predict anomaly scores based on reconstruction error.
        
        Args:
            X: Input data for prediction
            
        Returns:
            Array of anomaly scores (higher = more anomalous)
        """
        if not self.is_fitted:
            raise ValueError("Model not fitted. Call fit() first.")
        
        if isinstance(X, pd.DataFrame):
            X = X.values
        
        # Handle missing values
        X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)
        
        # Get reconstructions and calculate errors
        reconstructed = self.autoencoder.predict(X)
        reconstruction_errors = np.mean(np.square(X - reconstructed), axis=1)
        
        # Normalize scores to 0-1 range
        max_error = max(reconstruction_errors.max(), self.threshold * 2)
        anomaly_scores = reconstruction_errors / max_error
        anomaly_scores = np.clip(anomaly_scores, 0, 1)
        
        return anomaly_scores
    
    def predict_anomalies(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        """
        Predict binary anomaly labels.
        
        Args:
            X: Input data for prediction
            
        Returns:
            Array of binary predictions (1 = anomaly, 0 = normal)
        """
        anomaly_scores = self.predict_anomaly_scores(X)
        return (anomaly_scores > (self.threshold / (self.threshold * 2))).astype(int)


class EnsembleDetector:
    """Ensemble of multiple anomaly detection models."""
    
    def __init__(self, models: Optional[List] = None):
        """
        Initialize ensemble detector.
        
        Args:
            models: List of anomaly detection models
        """
        if models is None:
            self.models = [
                IsolationForestDetector(contamination=0.1),
                AutoencoderDetector(encoding_dim=16)
            ]
        else:
            self.models = models
        
        self.is_fitted = False
        self.model_weights = None
    
    def fit(self, X: Union[pd.DataFrame, np.ndarray], feature_names: Optional[List[str]] = None):
        """Train all models in the ensemble."""
        print("Training ensemble models...")
        
        for i, model in enumerate(self.models):
            print(f"Training model {i+1}/{len(self.models)}: {type(model).__name__}")
            model.fit(X, feature_names)
        
        # Equal weights for now (could be optimized based on validation performance)
        self.model_weights = np.ones(len(self.models)) / len(self.models)
        self.is_fitted = True
        
        print("Ensemble training completed!")
    
    def predict_anomaly_scores(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        """
        Predict ensemble anomaly scores.
        
        Args:
            X: Input data for prediction
            
        Returns:
            Array of weighted ensemble anomaly scores
        """
        if not self.is_fitted:
            raise ValueError("Ensemble not fitted. Call fit() first.")
        
        # Get predictions from all models
        all_scores = []
        for model in self.models:
            scores = model.predict_anomaly_scores(X)
            all_scores.append(scores)
        
        # Weighted average of scores
        ensemble_scores = np.average(all_scores, axis=0, weights=self.model_weights)
        
        return ensemble_scores
    
    def predict_anomalies(self, X: Union[pd.DataFrame, np.ndarray], threshold: float = 0.5) -> np.ndarray:
        """
        Predict binary anomaly labels using ensemble.
        
        Args:
            X: Input data for prediction
            threshold: Threshold for binary classification
            
        Returns:
            Array of binary predictions
        """
        scores = self.predict_anomaly_scores(X)
        return (scores > threshold).astype(int)


def create_sample_training_data(n_samples: int = 1000, n_features: int = 50) -> Tuple[np.ndarray, np.ndarray]:
    """
    Create sample training data for testing models.
    
    Args:
        n_samples: Number of samples to generate
        n_features: Number of features
        
    Returns:
        Tuple of (normal_data, anomalous_data)
    """
    np.random.seed(42)
    
    # Generate normal data (multivariate normal distribution)
    normal_data = np.random.multivariate_normal(
        mean=np.zeros(n_features),
        cov=np.eye(n_features),
        size=int(n_samples * 0.9)
    )
    
    # Generate anomalous data (shifted and scaled)
    anomalous_data = np.random.multivariate_normal(
        mean=np.ones(n_features) * 3,  # Shifted mean
        cov=np.eye(n_features) * 4,    # Larger variance
        size=int(n_samples * 0.1)
    )
    
    return normal_data, anomalous_data


def save_model(model, filepath: str):
    """Save trained model to disk."""
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    joblib.dump(model, filepath)
    print(f"Model saved to {filepath}")


def load_model(filepath: str):
    """Load trained model from disk."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Model file not found: {filepath}")
    
    model = joblib.load(filepath)
    print(f"Model loaded from {filepath}")
    return model


def evaluate_model_performance(model, X_test: np.ndarray, y_true: np.ndarray) -> Dict:
    """
    Evaluate model performance on test data.
    
    Args:
        model: Trained anomaly detection model
        X_test: Test features
        y_true: True anomaly labels
        
    Returns:
        Dictionary with performance metrics
    """
    # Get predictions
    y_pred = model.predict_anomalies(X_test)
    anomaly_scores = model.predict_anomaly_scores(X_test)
    
    # Calculate metrics
    from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score
    
    metrics = {
        'precision': precision_score(y_true, y_pred),
        'recall': recall_score(y_true, y_pred),
        'f1_score': f1_score(y_true, y_pred),
        'auc_score': roc_auc_score(y_true, anomaly_scores),
        'confusion_matrix': confusion_matrix(y_true, y_pred).tolist()
    }
    
    return metrics


# Example usage and testing
if __name__ == "__main__":
    print("Testing ML models for anomaly detection...")
    
    # Create sample data
    print("\n=== Creating Sample Data ===")
    normal_data, anomalous_data = create_sample_training_data(n_samples=1000, n_features=20)
    
    # Combine data
    X = np.vstack([normal_data, anomalous_data])
    y = np.hstack([np.zeros(len(normal_data)), np.ones(len(anomalous_data))])
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)
    
    print(f"Training data shape: {X_train.shape}")
    print(f"Test data shape: {X_test.shape}")
    print(f"Anomaly ratio in test set: {y_test.mean():.2%}")
    
    # Test Isolation Forest
    print("\n=== Testing Isolation Forest ===")
    iso_forest = IsolationForestDetector(contamination=0.1)
    iso_forest.fit(X_train)
    
    iso_scores = iso_forest.predict_anomaly_scores(X_test)
    iso_predictions = iso_forest.predict_anomalies(X_test)
    
    iso_metrics = evaluate_model_performance(iso_forest, X_test, y_test)
    print(f"Isolation Forest - Precision: {iso_metrics['precision']:.3f}, Recall: {iso_metrics['recall']:.3f}, F1: {iso_metrics['f1_score']:.3f}")
    
    # Test Autoencoder
    print("\n=== Testing Autoencoder ===")
    autoencoder = AutoencoderDetector(encoding_dim=8)
    autoencoder.fit(X_train)
    
    ae_scores = autoencoder.predict_anomaly_scores(X_test)
    ae_predictions = autoencoder.predict_anomalies(X_test)
    
    ae_metrics = evaluate_model_performance(autoencoder, X_test, y_test)
    print(f"Autoencoder - Precision: {ae_metrics['precision']:.3f}, Recall: {ae_metrics['recall']:.3f}, F1: {ae_metrics['f1_score']:.3f}")
    
    # Test Ensemble
    print("\n=== Testing Ensemble ===")
    ensemble = EnsembleDetector()
    ensemble.fit(X_train)
    
    ensemble_scores = ensemble.predict_anomaly_scores(X_test)
    ensemble_predictions = ensemble.predict_anomalies(X_test)
    
    ensemble_metrics = evaluate_model_performance(ensemble, X_test, y_test)
    print(f"Ensemble - Precision: {ensemble_metrics['precision']:.3f}, Recall: {ensemble_metrics['recall']:.3f}, F1: {ensemble_metrics['f1_score']:.3f}")
    
    # Test model saving/loading
    print("\n=== Testing Model Persistence ===")
    model_path = "/tmp/test_model.pkl"
    save_model(iso_forest, model_path)
    loaded_model = load_model(model_path)
    
    # Verify loaded model works
    loaded_scores = loaded_model.predict_anomaly_scores(X_test[:5])
    original_scores = iso_forest.predict_anomaly_scores(X_test[:5])
    
    print(f"Model persistence test: {'PASSED' if np.allclose(loaded_scores, original_scores) else 'FAILED'}")
