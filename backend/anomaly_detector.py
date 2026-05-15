"""
Anomaly Detection using Autoencoder
Trains on legitimate URL features to detect anomalies (potential phishing)
"""
import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset
from typing import Dict, List, Tuple
import logging
from pathlib import Path
import json
from url_analyzer import extract_url_features

logger = logging.getLogger("spectra_guard")

class URLAnomalyAutoencoder(nn.Module):
    """
    Deep Autoencoder for URL feature reconstruction
    Low reconstruction error = normal (legitimate)
    High reconstruction error = anomaly (potential phishing)
    """
    
    def __init__(self, input_dim: int, encoding_dim: int = 16):
        super().__init__()
        
        # Encoder
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 32),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(32, encoding_dim),
            nn.ReLU()
        )
        
        # Decoder
        self.decoder = nn.Sequential(
            nn.Linear(encoding_dim, 32),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(32, input_dim),
            nn.Sigmoid()
        )
        
    def forward(self, x):
        encoded = self.encoder(x)
        decoded = self.decoder(encoded)
        return decoded
    
    def get_encoded(self, x):
        """Get encoded representation (latent space)"""
        return self.encoder(x)

class AnomalyDetector:
    """
    Detects anomalous URLs using autoencoder reconstruction error
    """
    
    def __init__(self, model_path: str = "models/autoencoder.pth"):
        self.model_path = Path(__file__).parent.parent / model_path
        self.model = None
        self.input_dim = 25  # Number of URL features
        self.threshold = None
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        
        # Feature names (must match url_analyzer output)
        self.feature_names = [
            'url_length', 'domain_length', 'path_length', 'query_length',
            'subdomain_count', 'hyphen_count', 'dot_count', 'digit_count',
            'special_char_count', 'domain_entropy', 'url_entropy',
            'uses_https', 'has_port', 'has_ip_address', 'is_shortened',
            'keyword_count', 'has_suspicious_tld', 'has_homoglyphs',
            'has_at_symbol', 'has_double_slash', 'domain_has_brand_keyword',
            'has_many_subdomains', 'path_depth', 'has_hex_chars', 'punycode_present'
        ]
        
        self._load_or_train_model()
    
    def _generate_training_data(self, n_samples: int = 10000) -> Tuple[np.ndarray, np.ndarray]:
        """
        Generate synthetic training data for legitimate URLs
        In production, replace with real legitimate URL dataset
        """
        np.random.seed(42)
        
        # Legitimate URL feature distributions
        data = np.column_stack([
            np.random.normal(45, 15, n_samples),      # url_length
            np.random.normal(15, 5, n_samples),       # domain_length
            np.random.normal(10, 8, n_samples),       # path_length
            np.random.normal(5, 5, n_samples),        # query_length
            np.random.poisson(0.3, n_samples),        # subdomain_count
            np.random.poisson(0.5, n_samples),        # hyphen_count
            np.random.normal(2.5, 1, n_samples),      # dot_count
            np.random.poisson(1, n_samples),          # digit_count
            np.random.poisson(0.8, n_samples),        # special_char_count
            np.random.normal(3.2, 0.4, n_samples),    # domain_entropy
            np.random.normal(3.8, 0.5, n_samples),    # url_entropy
            np.random.binomial(1, 0.95, n_samples),   # uses_https
            np.random.binomial(1, 0.02, n_samples),   # has_port
            np.random.binomial(1, 0.01, n_samples),   # has_ip_address
            np.random.binomial(1, 0.05, n_samples),   # is_shortened
            np.random.poisson(0.3, n_samples),        # keyword_count
            np.random.binomial(1, 0.02, n_samples),   # has_suspicious_tld
            np.random.binomial(1, 0.01, n_samples),   # has_homoglyphs
            np.random.binomial(1, 0.001, n_samples),  # has_at_symbol
            np.random.binomial(1, 0.01, n_samples),   # has_double_slash
            np.random.binomial(1, 0.1, n_samples),    # domain_has_brand_keyword
            np.random.binomial(1, 0.05, n_samples),   # has_many_subdomains
            np.random.poisson(2, n_samples),          # path_depth
            np.random.binomial(1, 0.005, n_samples),  # has_hex_chars
            np.random.binomial(1, 0.001, n_samples),  # punycode_present
        ])
        
        # Normalize to [0, 1] range
        data = (data - data.min(axis=0)) / (data.max(axis=0) - data.min(axis=0) + 1e-8)
        
        return data.astype(np.float32)
    
    def _train_model(self):
        """Train the autoencoder on legitimate URL features"""
        logger.info("Training anomaly detection autoencoder...")
        
        # Generate training data
        X_train = self._generate_training_data(10000)
        X_val = self._generate_training_data(2000)
        
        # Convert to PyTorch tensors
        train_dataset = TensorDataset(torch.FloatTensor(X_train))
        val_dataset = TensorDataset(torch.FloatTensor(X_val))
        
        train_loader = DataLoader(train_dataset, batch_size=64, shuffle=True)
        val_loader = DataLoader(val_dataset, batch_size=64)
        
        # Initialize model
        self.model = URLAnomalyAutoencoder(self.input_dim).to(self.device)
        criterion = nn.MSELoss()
        optimizer = optim.Adam(self.model.parameters(), lr=0.001)
        
        # Training loop
        n_epochs = 50
        best_val_loss = float('inf')
        
        for epoch in range(n_epochs):
            # Training
            self.model.train()
            train_loss = 0
            for batch in train_loader:
                x = batch[0].to(self.device)
                optimizer.zero_grad()
                reconstructed = self.model(x)
                loss = criterion(reconstructed, x)
                loss.backward()
                optimizer.step()
                train_loss += loss.item()
            
            # Validation
            self.model.eval()
            val_loss = 0
            with torch.no_grad():
                for batch in val_loader:
                    x = batch[0].to(self.device)
                    reconstructed = self.model(x)
                    loss = criterion(reconstructed, x)
                    val_loss += loss.item()
            
            avg_train_loss = train_loss / len(train_loader)
            avg_val_loss = val_loss / len(val_loader)
            
            if (epoch + 1) % 10 == 0:
                logger.info(f"Epoch {epoch+1}/{n_epochs} - Train Loss: {avg_train_loss:.4f}, Val Loss: {avg_val_loss:.4f}")
            
            # Save best model
            if avg_val_loss < best_val_loss:
                best_val_loss = avg_val_loss
                torch.save(self.model.state_dict(), self.model_path)
        
        # Set threshold at 95th percentile of reconstruction errors on validation set
        self.model.eval()
        errors = []
        with torch.no_grad():
            for batch in val_loader:
                x = batch[0].to(self.device)
                reconstructed = self.model(x)
                mse = torch.mean((reconstructed - x) ** 2, dim=1)
                errors.extend(mse.cpu().numpy())
        
        self.threshold = np.percentile(errors, 95)
        logger.info(f"Anomaly threshold set to: {self.threshold:.4f}")
    
    def _load_or_train_model(self):
        """Load existing model or train a new one"""
        # Create models directory if it doesn't exist
        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        
        if self.model_path.exists():
            logger.info(f"Loading autoencoder from {self.model_path}")
            self.model = URLAnomalyAutoencoder(self.input_dim).to(self.device)
            self.model.load_state_dict(torch.load(self.model_path, map_location=self.device))
            self.model.eval()
            self.threshold = 0.1  # Default threshold, would be loaded from config
        else:
            self._train_model()
    
    def extract_features_vector(self, url: str) -> np.ndarray:
        """Extract and normalize features for a URL"""
        features = extract_url_features(url)
        
        # Create feature vector in correct order
        vector = []
        for name in self.feature_names:
            vector.append(features.get(name, 0))
        
        return np.array(vector, dtype=np.float32)
    
    def detect_anomaly(self, url: str) -> Dict:
        """
        Detect if URL is anomalous (potential phishing)
        Returns anomaly score and reconstruction error
        """
        if self.model is None:
            return {
                "is_anomaly": False,
                "anomaly_score": 0.0,
                "reconstruction_error": 0.0,
                "confidence": 0.0
            }
        
        # Extract features
        features = self.extract_features_vector(url)
        
        # Normalize (using same normalization as training)
        # In production, save and load normalization parameters
        features = (features - features.min()) / (features.max() - features.min() + 1e-8)
        
        # Convert to tensor
        x = torch.FloatTensor(features).unsqueeze(0).to(self.device)
        
        # Get reconstruction
        self.model.eval()
        with torch.no_grad():
            reconstructed = self.model(x)
            reconstruction_error = torch.mean((reconstructed - x) ** 2).item()
        
        # Get latent representation (for feature importance)
        with torch.no_grad():
            latent = self.model.get_encoded(x).cpu().numpy()[0]
        
        # Determine if anomalous
        is_anomaly = reconstruction_error > self.threshold
        anomaly_score = min(reconstruction_error / (self.threshold * 2), 1.0)
        
        # Confidence based on how far above threshold
        if is_anomaly:
            confidence = min((reconstruction_error - self.threshold) / self.threshold, 1.0)
        else:
            confidence = 1.0 - (reconstruction_error / self.threshold)
        
        return {
            "is_anomaly": is_anomaly,
            "anomaly_score": round(anomaly_score, 4),
            "reconstruction_error": round(reconstruction_error, 6),
            "threshold": round(self.threshold, 6),
            "confidence": round(confidence, 4),
            "latent_representation": latent.tolist()
        }
    
    def get_feature_contributions(self, url: str) -> Dict[str, float]:
        """
        Get which features contributed most to anomaly
        Uses gradient-based feature attribution
        """
        if self.model is None:
            return {}
        
        features = self.extract_features_vector(url)
        features = (features - features.min()) / (features.max() - features.min() + 1e-8)
        
        x = torch.FloatTensor(features).unsqueeze(0).to(self.device)
        x.requires_grad_(True)
        
        self.model.eval()
        reconstructed = self.model(x)
        loss = torch.mean((reconstructed - x) ** 2)
        
        # Compute gradients
        loss.backward()
        gradients = x.grad[0].cpu().numpy()
        
        # Feature contributions = |gradient| * |feature|
        contributions = np.abs(gradients) * np.abs(features)
        contributions = contributions / contributions.sum()
        
        # Map back to feature names
        return {
            name: float(contributions[i])
            for i, name in enumerate(self.feature_names)
        }

# Singleton instance
_anomaly_detector = None

def get_anomaly_detector():
    """Get or create anomaly detector singleton"""
    global _anomaly_detector
    if _anomaly_detector is None:
        _anomaly_detector = AnomalyDetector()
    return _anomaly_detector