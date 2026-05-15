"""
Graph-Based Brand Trust Scoring System
Builds a knowledge graph of brand relationships and computes trust scores
"""
import json
import networkx as nx
from typing import Dict, List, Set, Tuple
from pathlib import Path
import numpy as np
from urllib.parse import urlparse
import logging

logger = logging.getLogger("spectra_guard")

class BrandTrustGraph:
    """
    Builds and maintains a knowledge graph of brand relationships:
    - Brands → Official Domains
    - Domains → Subdomains
    - Domains → Trusted Links (known safe resources)
    - Cross-brand relationships (acquisitions, partnerships)
    """
    
    def __init__(self):
        self.graph = nx.DiGraph()
        self.brand_registry = self._load_brand_registry()
        self._build_graph()
        
    def _load_brand_registry(self) -> Dict:
        """Load brand registry data"""
        path = Path(__file__).parent / "brand_registry.json"
        with open(path) as f:
            return json.load(f)["brands"]
    
    def _build_graph(self):
        """Build the brand trust knowledge graph"""
        # Add brand nodes
        for brand in self.brand_registry:
            brand_id = f"brand:{brand['name']}"
            self.graph.add_node(
                brand_id,
                type='brand',
                category=brand['category'],
                trust_score=1.0  # Brands are fully trusted
            )
            
            # Add domain nodes and edges
            for domain in brand['official_domains']:
                domain_id = f"domain:{domain}"
                self.graph.add_node(
                    domain_id,
                    type='domain',
                    trust_score=1.0
                )
                # Brand → Domain edge
                self.graph.add_edge(brand_id, domain_id, relationship='owns')
                
                # Add common subdomains
                common_subdomains = ['www', 'mail', 'login', 'secure', 'account']
                for sub in common_subdomains:
                    subdomain = f"{sub}.{domain}"
                    sub_id = f"subdomain:{subdomain}"
                    self.graph.add_node(
                        sub_id,
                        type='subdomain',
                        trust_score=0.95  # Subdomains slightly less trusted
                    )
                    self.graph.add_edge(domain_id, sub_id, relationship='subdomain')
        
        # Add cross-brand relationships (acquisitions, partnerships)
        self._add_cross_brand_relationships()
        
        logger.info(f"Built brand graph with {self.graph.number_of_nodes()} nodes "
                   f"and {self.graph.number_of_edges()} edges")
    
    def _add_cross_brand_relationships(self):
        """Add known relationships between brands"""
        relationships = [
            ('brand:Google', 'brand:YouTube', 'acquired'),
            ('brand:Facebook', 'brand:Instagram', 'acquired'),
            ('brand:Facebook', 'brand:WhatsApp', 'acquired'),
            ('brand:Microsoft', 'brand:LinkedIn', 'acquired'),
            ('brand:Amazon', 'brand:Whole Foods', 'acquired'),
            ('brand:PayPal', 'brand:Venmo', 'owns'),
        ]
        
        for source, target, rel_type in relationships:
            if self.graph.has_node(source) and self.graph.has_node(target):
                self.graph.add_edge(source, target, relationship=rel_type)
    
    def compute_domain_trust(self, domain: str) -> Tuple[float, List[str]]:
        """
        Compute trust score for a domain using graph algorithms
        Returns (trust_score, reasoning)
        """
        domain_id = f"domain:{domain}"
        subdomain_id = f"subdomain:{domain}"
        
        reasons = []
        
        # Direct match with known domain
        if self.graph.has_node(domain_id):
            return 1.0, ["Direct match with official brand domain"]
        
        # Check if it's a known subdomain
        if self.graph.has_node(subdomain_id):
            trust = self.graph.nodes[subdomain_id]['trust_score']
            return trust, [f"Recognized subdomain of official domain"]
        
        # Use graph similarity for unknown domains
        max_similarity = 0.0
        best_match = None
        
        for node in self.graph.nodes():
            if self.graph.nodes[node].get('type') in ['domain', 'subdomain']:
                node_domain = node.split(':', 1)[1]
                similarity = self._domain_similarity(domain, node_domain)
                
                if similarity > max_similarity:
                    max_similarity = similarity
                    best_match = node_domain
        
        if max_similarity > 0.7:
            # Apply PageRank-style trust propagation
            trust_score = max_similarity * 0.8
            reasons.append(f"Similar to known domain '{best_match}' ({max_similarity:.0%} match)")
            
            # Check if the similar domain is in the graph's neighborhood
            if best_match:
                similar_node = f"domain:{best_match}" if 'domain' in best_match else f"subdomain:{best_match}"
                if self.graph.has_node(similar_node):
                    # Get neighbors (brands that own this domain)
                    predecessors = list(self.graph.predecessors(similar_node))
                    if predecessors:
                        brand_names = [p.replace('brand:', '') for p in predecessors]
                        reasons.append(f"Associated with brands: {', '.join(brand_names)}")
            
            return trust_score, reasons
        
        return 0.0, ["Domain not found in brand trust graph"]
    
    def _domain_similarity(self, d1: str, d2: str) -> float:
        """Calculate similarity between two domains using Jaccard and Levenshtein"""
        from difflib import SequenceMatcher
        
        # Clean domains
        d1_clean = d1.split('.')[0]
        d2_clean = d2.split('.')[0]
        
        # Use SequenceMatcher for similarity
        return SequenceMatcher(None, d1_clean, d2_clean).ratio()
    
    def get_brand_neighbors(self, brand_name: str) -> List[str]:
        """Get all domains and subdomains associated with a brand"""
        brand_id = f"brand:{brand_name}"
        if not self.graph.has_node(brand_id):
            return []
        
        neighbors = []
        for neighbor in self.graph.successors(brand_id):
            if self.graph.nodes[neighbor].get('type') in ['domain', 'subdomain']:
                neighbors.append(neighbor.split(':', 1)[1])
        
        return neighbors
    
    def compute_graph_based_risk(self, url: str, detected_brand: str = None) -> Dict:
        """
        Compute risk score based on graph position and relationships
        """
        try:
            parsed = urlparse(url)
            domain = parsed.hostname.lower().replace('www.', '') if parsed.hostname else ""
            
            # Get trust score for the domain
            trust_score, reasons = self.compute_domain_trust(domain)
            
            # If a brand was detected, check graph distance
            if detected_brand:
                brand_id = f"brand:{detected_brand}"
                domain_id = f"domain:{domain}"
                
                if self.graph.has_node(brand_id) and self.graph.has_node(domain_id):
                    # Calculate shortest path between brand and domain
                    try:
                        path_length = nx.shortest_path_length(
                            self.graph, brand_id, domain_id
                        )
                        # Shorter path = more related = lower risk
                        if path_length == 1:  # Direct connection
                            return {
                                "risk_score": 0.0,
                                "trust_score": 1.0,
                                "reasons": ["Directly connected to brand in trust graph"],
                                "graph_distance": path_length
                            }
                        elif path_length <= 3:
                            return {
                                "risk_score": 0.2,
                                "trust_score": 0.8,
                                "reasons": [f"Connected to brand via {path_length-1} intermediate nodes"],
                                "graph_distance": path_length
                            }
                    except (nx.NetworkXNoPath, nx.NodeNotFound):
                        pass
            
            # Inverse relationship: lower trust = higher risk
            risk_score = 1.0 - trust_score
            
            return {
                "risk_score": round(risk_score, 4),
                "trust_score": trust_score,
                "reasons": reasons,
                "graph_distance": None
            }
            
        except Exception as e:
            logger.error(f"Graph risk computation failed: {e}")
            return {
                "risk_score": 0.5,  # Default moderate risk
                "trust_score": 0.5,
                "reasons": ["Graph analysis failed, using default"],
                "graph_distance": None
            }

# Singleton instance
_brand_graph = None

def get_brand_graph():
    """Get or create the brand trust graph singleton"""
    global _brand_graph
    if _brand_graph is None:
        _brand_graph = BrandTrustGraph()
    return _brand_graph