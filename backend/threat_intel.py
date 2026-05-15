"""
Threat Intelligence Integration Module
Connects to PhishTank, VirusTotal, and AbuseIPDB for global threat data
"""
import aiohttp
import asyncio
from typing import Dict, List, Optional, Tuple
import json
from datetime import datetime, timedelta
import hashlib
import logging
from cachetools import TTLCache
from urllib.parse import urlparse

logger = logging.getLogger("spectra_guard")

class ThreatIntelligence:
    """
    Aggregates threat data from multiple sources:
    - PhishTank: Known phishing URLs
    - VirusTotal: URL reputation
    - AbuseIPDB: IP reputation
    - Google Safe Browsing: Malware/phishing lists
    """
    
    def __init__(self):
        # Cache results to avoid rate limiting
        self.cache = TTLCache(maxsize=1000, ttl=3600)  # 1 hour TTL
        
        # API keys (should be loaded from environment variables)
        self.virustotal_key = None  # Set via environment
        self.abuseipdb_key = None    # Set via environment
        
        # Rate limiting
        self.api_calls = {}
        
    async def check_phishtank(self, url: str) -> Dict:
        """Check URL against PhishTank database"""
        cache_key = f"phishtank:{hashlib.md5(url.encode()).hexdigest()}"
        
        if cache_key in self.cache:
            return self.cache[cache_key]
        
        try:
            # PhishTank API (free, no key required for basic checks)
            api_url = "http://checkurl.phishtank.com/checkurl/"
            payload = {
                'url': url,
                'format': 'json',
                'app_key': 'YOUR_APP_KEY'  # Register for one
            }
            
            async with aiohttp.ClientSession() as session:
                async with session.post(api_url, data=payload) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        result = {
                            "phishing": data.get('results', {}).get('in_database', False),
                            "confidence": data.get('results', {}).get('phish_confidence', 0),
                            "source": "phishtank"
                        }
                        self.cache[cache_key] = result
                        return result
        except Exception as e:
            logger.error(f"PhishTank check failed: {e}")
        
        return {"phishing": False, "confidence": 0, "source": "phishtank"}
    
    async def check_virustotal(self, url: str) -> Dict:
        """Check URL against VirusTotal"""
        if not self.virustotal_key:
            return {"malicious": 0, "suspicious": 0, "source": "virustotal"}
        
        cache_key = f"vt:{hashlib.md5(url.encode()).hexdigest()}"
        
        if cache_key in self.cache:
            return self.cache[cache_key]
        
        try:
            # Rate limiting
            today = datetime.now().strftime("%Y-%m-%d")
            self.api_calls[today] = self.api_calls.get(today, 0) + 1
            if self.api_calls[today] > 500:  # Free tier limit
                return {"malicious": 0, "suspicious": 0, "source": "virustotal"}
            
            api_url = "https://www.virustotal.com/api/v3/urls"
            url_id = hashlib.sha256(url.encode()).hexdigest()
            
            headers = {"x-apikey": self.virustotal_key}
            
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{api_url}/{url_id}", headers=headers) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                        result = {
                            "malicious": stats.get('malicious', 0),
                            "suspicious": stats.get('suspicious', 0),
                            "harmless": stats.get('harmless', 0),
                            "total": sum(stats.values()),
                            "source": "virustotal"
                        }
                        self.cache[cache_key] = result
                        return result
        except Exception as e:
            logger.error(f"VirusTotal check failed: {e}")
        
        return {"malicious": 0, "suspicious": 0, "source": "virustotal"}
    
    async def check_abuseipdb(self, domain: str) -> Dict:
        """Check domain IP reputation"""
        if not self.abuseipdb_key:
            return {"abuse_score": 0, "source": "abuseipdb"}
        
        cache_key = f"abuse:{domain}"
        
        if cache_key in self.cache:
            return self.cache[cache_key]
        
        try:
            # Resolve domain to IP (simplified)
            import socket
            ip = socket.gethostbyname(domain)
            
            api_url = "https://api.abuseipdb.com/api/v2/check"
            headers = {
                'Key': self.abuseipdb_key,
                'Accept': 'application/json'
            }
            params = {
                'ipAddress': ip,
                'maxAgeInDays': 90
            }
            
            async with aiohttp.ClientSession() as session:
                async with session.get(api_url, headers=headers, params=params) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        result = {
                            "abuse_score": data.get('data', {}).get('abuseConfidenceScore', 0),
                            "total_reports": data.get('data', {}).get('totalReports', 0),
                            "country": data.get('data', {}).get('countryCode'),
                            "source": "abuseipdb"
                        }
                        self.cache[cache_key] = result
                        return result
        except Exception as e:
            logger.error(f"AbuseIPDB check failed: {e}")
        
        return {"abuse_score": 0, "source": "abuseipdb"}
    
    async def check_google_safebrowsing(self, url: str) -> Dict:
        """Check against Google Safe Browsing"""
        cache_key = f"gsb:{hashlib.md5(url.encode()).hexdigest()}"
        
        if cache_key in self.cache:
            return self.cache[cache_key]
        
        try:
            # Google Safe Browsing API v4
            api_key = "YOUR_API_KEY"  # Set via environment
            api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
            
            payload = {
                "client": {
                    "clientId": "spectra-guard",
                    "clientVersion": "2.0.0"
                },
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }
            
            async with aiohttp.ClientSession() as session:
                async with session.post(api_url, json=payload) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        matches = data.get('matches', [])
                        result = {
                            "threat_detected": len(matches) > 0,
                            "threat_types": [m['threatType'] for m in matches],
                            "source": "google_safebrowsing"
                        }
                        self.cache[cache_key] = result
                        return result
        except Exception as e:
            logger.error(f"Google Safe Browsing check failed: {e}")
        
        return {"threat_detected": False, "threat_types": [], "source": "google_safebrowsing"}
    
    async def aggregate_threat_intel(self, url: str) -> Dict:
        """
        Aggregate threat intelligence from all sources
        Returns combined risk score and evidence
        """
        parsed = urlparse(url)
        domain = parsed.hostname.lower() if parsed.hostname else ""
        
        # Run all checks concurrently
        tasks = [
            self.check_phishtank(url),
            self.check_virustotal(url),
            self.check_abuseipdb(domain),
            self.check_google_safebrowsing(url)
        ]
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        phishtank, virustotal, abuseipdb, safebrowsing = results
        
        # Calculate combined risk score
        risk_score = 0.0
        evidence = []
        
        # PhishTank
        if isinstance(phishtank, dict) and phishtank.get('phishing'):
            risk_score += 0.3
            evidence.append(f"Listed in PhishTank (confidence: {phishtank.get('confidence', 0)}%)")
        
        # VirusTotal
        if isinstance(virustotal, dict):
            malicious = virustotal.get('malicious', 0)
            total = virustotal.get('total', 1)
            if total > 0:
                vt_score = malicious / total
                risk_score += vt_score * 0.25
                if malicious > 0:
                    evidence.append(f"{malicious}/{total} security vendors flagged as malicious")
        
        # AbuseIPDB
        if isinstance(abuseipdb, dict):
            abuse_score = abuseipdb.get('abuse_score', 0) / 100
            risk_score += abuse_score * 0.2
            if abuse_score > 0.5:
                evidence.append(f"IP address has {abuse_score*100:.0f}% abuse confidence score")
        
        # Google Safe Browsing
        if isinstance(safebrowsing, dict) and safebrowsing.get('threat_detected'):
            risk_score += 0.4
            threat_types = ', '.join(safebrowsing.get('threat_types', []))
            evidence.append(f"Listed in Google Safe Browsing ({threat_types})")
        
        return {
            "risk_score": min(risk_score, 1.0),
            "evidence": evidence,
            "details": {
                "phishtank": phishtank if not isinstance(phishtank, Exception) else None,
                "virustotal": virustotal if not isinstance(virustotal, Exception) else None,
                "abuseipdb": abuseipdb if not isinstance(abuseipdb, Exception) else None,
                "safebrowsing": safebrowsing if not isinstance(safebrowsing, Exception) else None
            }
        }

# Singleton instance
_threat_intel = None

def get_threat_intel():
    """Get or create threat intelligence singleton"""
    global _threat_intel
    if _threat_intel is None:
        _threat_intel = ThreatIntelligence()
    return _threat_intel