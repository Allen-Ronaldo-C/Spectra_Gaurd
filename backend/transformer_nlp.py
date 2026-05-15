"""
Transformer-Based Content Analysis
Uses DistilBERT for semantic understanding of page content
"""
import torch
import torch.nn as nn
from transformers import DistilBertTokenizer, DistilBertModel, DistilBertForSequenceClassification
from typing import Dict, List, Tuple
import numpy as np
from pathlib import Path
import logging
import json

logger = logging.getLogger("spectra_guard")

class PhishingTransformer(nn.Module):
    """
    DistilBERT model fine-tuned for phishing detection
    """
    
    def __init__(self, model_name: str = "distilbert-base-uncased", num_labels: int = 2):
        super().__init__()
        self.bert = DistilBertModel.from_pretrained(model_name)
        self.dropout = nn.Dropout(0.1)
        self.classifier = nn.Linear(768, num_labels)
        
    def forward(self, input_ids, attention_mask):
        outputs = self.bert(input_ids=input_ids, attention_mask=attention_mask)
        pooled = outputs.last_hidden_state[:, 0, :]  # CLS token
        pooled = self.dropout(pooled)
        logits = self.classifier(pooled)
        return logits

class TransformerContentAnalyzer:
    """
    Advanced content analysis using transformer models
    Captures semantic meaning and context, not just keywords
    """
    
    def __init__(self, model_path: str = "models/distilbert_phishing"):
        self.model_path = Path(__file__).parent.parent / model_path
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        
        # Initialize tokenizer
        self.tokenizer = DistilBertTokenizer.from_pretrained('distilbert-base-uncased')
        
        # Initialize or load model
        self.model = self._load_or_create_model()
        self.model.to(self.device)
        self.model.eval()
        
        # Phishing keywords for hybrid approach
        self.phishing_keywords = self._load_phishing_keywords()
        
        logger.info(f"Transformer model loaded on {self.device}")
    
    def _load_phishing_keywords(self) -> List[str]:
        """Load phishing keywords for hybrid approach"""
        path = Path(__file__).parent / "phishing_data.json"
        with open(path) as f:
            data = json.load(f)
            return data.get("phishing_keywords", [])
    
    def _load_or_create_model(self):
        """Load fine-tuned model or create base model"""
        if self.model_path.exists():
            logger.info(f"Loading fine-tuned model from {self.model_path}")
            model = PhishingTransformer()
            model.load_state_dict(torch.load(self.model_path, map_location='cpu'))
            return model
        else:
            logger.info("Creating base DistilBERT model (not fine-tuned)")
            return PhishingTransformer()
    
    def _fine_tune_model(self, train_data=None):
        """
        Fine-tune the model on phishing dataset
        In production, use real labeled data
        """
        # This would be implemented with real training data
        # For now, we'll use the base model
        pass
    
    def analyze_content(self, page_text: str, page_title: str = "") -> Dict:
        """
        Analyze page content using transformer model
        Returns risk score and explanation
        """
        # Combine title and text
        full_text = f"{page_title} [SEP] {page_text}" if page_title else page_text
        
        # Truncate to model limits (512 tokens)
        inputs = self.tokenizer(
            full_text,
            max_length=512,
            truncation=True,
            padding='max_length',
            return_tensors='pt'
        )
        
        # Move to device
        input_ids = inputs['input_ids'].to(self.device)
        attention_mask = inputs['attention_mask'].to(self.device)
        
        # Get predictions
        with torch.no_grad():
            logits = self.model(input_ids, attention_mask)
            probabilities = torch.softmax(logits, dim=1)[0]
            
            # Assuming index 1 is phishing
            phishing_prob = probabilities[1].item()
            legitimate_prob = probabilities[0].item()
        
        # Get attention weights for interpretability
        # This is simplified - in production you'd extract attention patterns
        important_tokens = self._extract_important_tokens(input_ids[0])
        
        # Hybrid approach: combine with keyword matching
        keyword_score = self._keyword_match_score(full_text)
        
        # Combine transformer and keyword scores
        # Transformer gets higher weight (70%) for semantic understanding
        combined_score = 0.7 * phishing_prob + 0.3 * keyword_score
        
        # Extract suspicious phrases (for explanation)
        suspicious_phrases = self._extract_suspicious_phrases(full_text)
        
        return {
            "risk_score": round(combined_score, 4),
            "transformer_score": round(phishing_prob, 4),
            "keyword_score": round(keyword_score, 4),
            "phishing_probability": phishing_prob,
            "legitimate_probability": legitimate_prob,
            "suspicious_phrases": suspicious_phrases[:5],  # Top 5
            "important_tokens": important_tokens[:10],  # Top 10
            "model_used": "distilbert"
        }
    
    def _keyword_match_score(self, text: str) -> float:
        """Simple keyword matching as fallback/ensemble"""
        text_lower = text.lower()
        matches = 0
        for keyword in self.phishing_keywords:
            if keyword in text_lower:
                matches += 1
        
        # Normalize score
        return min(matches / 10, 1.0)  # Cap at 10 keywords
    
    def _extract_important_tokens(self, input_ids) -> List[str]:
        """Extract important tokens (simplified)"""
        # In production, use attention weights or gradient-based attribution
        tokens = self.tokenizer.convert_ids_to_tokens(input_ids)
        # Return non-special tokens
        return [t for t in tokens if t not in ['[CLS]', '[SEP]', '[PAD]']][:20]
    
    def _extract_suspicious_phrases(self, text: str) -> List[str]:
        """Extract suspicious phrases using pattern matching"""
        suspicious = []
        
        # Common phishing patterns
        patterns = [
            (r'verify your (account|identity|information)', 'Account verification request'),
            (r'your account (has been|will be) (suspended|locked|blocked)', 'Account suspension threat'),
            (r'click here to (verify|confirm|update)', 'Suspicious call-to-action'),
            (r'enter your (password|pin|otp|credit card)', 'Credential harvesting'),
            (r'you have (won|been selected)', 'Prize/lottery scam'),
            (r'urgent action required', 'Urgency pressure tactic'),
            (r'limited time offer', 'Scarcity tactic'),
            (r'government (notice|warning|alert)', 'Government impersonation'),
            (r'tax refund', 'Tax scam'),
            (r'delivery (failed|pending|on hold)', 'Package delivery scam')
        ]
        
        import re
        for pattern, description in patterns:
            if re.search(pattern, text, re.IGNORECASE):
                suspicious.append(description)
        
        return suspicious

# Singleton instance
_transformer_analyzer = None

def get_transformer_analyzer():
    """Get or create transformer analyzer singleton"""
    global _transformer_analyzer
    if _transformer_analyzer is None:
        _transformer_analyzer = TransformerContentAnalyzer()
    return _transformer_analyzer