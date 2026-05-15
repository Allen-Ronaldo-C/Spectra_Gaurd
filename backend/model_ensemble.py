"""
Model Ensemble - Combines all advanced models for final prediction
"""
from typing import Dict, List, Tuple
import numpy as np
from collections import Counter
import logging

from graph_trust import get_brand_graph  # Fixed import name
from threat_intel import get_threat_intel
from anomaly_detector import get_anomaly_detector
from transformer_nlp import get_transformer_analyzer
from brand_detector import detect_brand_impersonation
from url_analyzer import extract_url_features, score_url_heuristic
from risk_engine import fuse_scores

logger = logging.getLogger("spectra_guard")

class ModelEnsemble:
    """
    Combines predictions from multiple models:
    - Graph-based brand trust
    - Threat intelligence feeds
    - Autoencoder anomaly detection
    - Transformer NLP
    - Traditional ML (RandomForest)
    - Heuristic rules
    """
    
    def __init__(self):
        self.brand_graph = get_brand_graph()
        self.threat_intel = get_threat_intel()
        self.anomaly_detector = get_anomaly_detector()
        self.transformer = get_transformer_analyzer()
        
        # Model weights (can be learned via meta-learning)
        self.model_weights = {
            'graph_brand': 0.20,
            'threat_intel': 0.15,
            'anomaly': 0.15,
            'transformer': 0.20,
            'traditional_ml': 0.15,
            'heuristic': 0.15
        }
        
        logger.info("Model ensemble initialized with all advanced models")
    
    async def predict(self, url: str, page_text: str = "", page_title: str = "") -> Dict:
        """
        Get ensemble prediction from all models
        """
        # Run all models
        predictions = await self._get_all_predictions(url, page_text, page_title)
        
        # Weighted ensemble
        weighted_score = 0.0
        all_reasons = []
        model_contributions = {}
        
        for model_name, prediction in predictions.items():
            weight = self.model_weights.get(model_name, 0.1)
            score = prediction.get('risk_score', 0)
            
            weighted_score += weight * score
            model_contributions[model_name] = {
                'score': score,
                'weight': weight,
                'contribution': weight * score
            }
            
            # Add reasons
            reasons = prediction.get('reasons', [])
            if isinstance(reasons, list):
                all_reasons.extend(reasons)
            elif isinstance(reasons, str):
                all_reasons.append(reasons)
        
        # Normalize score
        final_score = min(weighted_score, 1.0)
        
        # Calculate model agreement
        agreement = self._calculate_agreement(predictions)
        
        # Determine if we have high confidence
        high_confidence_models = sum(1 for p in predictions.values() 
                                     if p.get('confidence', 0) > 0.8)
        confidence = min(high_confidence_models / len(predictions) + 0.2, 1.0)
        
        return {
            'final_score': round(final_score, 4),
            'risk_level': self._get_risk_level(final_score),
            'should_block': final_score >= 0.45,
            'confidence': round(confidence, 4),
            'agreement': agreement,
            'reasons': list(set(all_reasons))[:10],  # Unique reasons, top 10
            'model_contributions': model_contributions,
            'model_predictions': {
                name: {
                    'score': p['risk_score'],
                    'confidence': p.get('confidence', 0.5)
                }
                for name, p in predictions.items()
            }
        }
    
    async def _get_all_predictions(self, url: str, page_text: str, page_title: str) -> Dict:
        """Get predictions from all models"""
        predictions = {}
        
        # 1. Graph-based brand trust
        brand_result = detect_brand_impersonation(url, page_text, page_title)
        graph_result = self.brand_graph.compute_graph_based_risk(
            url, 
            brand_result.get('impersonated_brand')
        )
        predictions['graph_brand'] = {
            'risk_score': graph_result['risk_score'],
            'reasons': graph_result['reasons'],
            'confidence': 0.9 if graph_result['trust_score'] > 0 else 0.5
        }
        
        # 2. Threat intelligence
        threat_result = await self.threat_intel.aggregate_threat_intel(url)
        predictions['threat_intel'] = {
            'risk_score': threat_result['risk_score'],
            'reasons': threat_result['evidence'],
            'confidence': 0.85 if threat_result['risk_score'] > 0.5 else 0.6
        }
        
        # 3. Anomaly detection
        anomaly_result = self.anomaly_detector.detect_anomaly(url)
        predictions['anomaly'] = {
            'risk_score': anomaly_result['anomaly_score'],
            'reasons': [f"Anomaly detected (reconstruction error: {anomaly_result['reconstruction_error']:.4f})"] 
                     if anomaly_result['is_anomaly'] else ["No anomaly detected"],
            'confidence': anomaly_result['confidence']
        }
        
        # 4. Transformer NLP (if content available)
        if page_text:
            transformer_result = self.transformer.analyze_content(page_text, page_title)
            predictions['transformer'] = {
                'risk_score': transformer_result['risk_score'],
                'reasons': transformer_result['suspicious_phrases'],
                'confidence': max(transformer_result['phishing_probability'], 
                                transformer_result['legitimate_probability'])
            }
        else:
            predictions['transformer'] = {
                'risk_score': 0.0,
                'reasons': ['No content available for analysis'],
                'confidence': 0.0
            }
        
        # 5. Traditional ML (RandomForest)
        from rf_classifier import predict_url
        url_features = extract_url_features(url)
        ml_score, ml_confidence = predict_url(url_features)
        predictions['traditional_ml'] = {
            'risk_score': ml_score,
            'reasons': ['ML model prediction'],
            'confidence': ml_confidence
        }
        
        # 6. Heuristic rules
        heuristic_score, heuristic_reasons = score_url_heuristic(url_features)
        predictions['heuristic'] = {
            'risk_score': heuristic_score,
            'reasons': heuristic_reasons,
            'confidence': 0.7
        }
        
        return predictions
    
    def _calculate_agreement(self, predictions: Dict) -> float:
        """Calculate agreement between models (0-1)"""
        scores = [p['risk_score'] for p in predictions.values()]
        
        # Use standard deviation as inverse of agreement
        std_dev = np.std(scores)
        agreement = 1.0 - min(std_dev * 2, 1.0)
        
        return round(agreement, 4)
    
    def _get_risk_level(self, score: float) -> str:
        """Convert score to risk level"""
        if score >= 0.8:
            return "CRITICAL"
        elif score >= 0.6:
            return "HIGH"
        elif score >= 0.4:
            return "MEDIUM"
        elif score >= 0.2:
            return "LOW"
        else:
            return "SAFE"

# Singleton instance
_ensemble = None

def get_ensemble():
    """Get or create model ensemble singleton"""
    global _ensemble
    if _ensemble is None:
        _ensemble = ModelEnsemble()
    return _ensemble