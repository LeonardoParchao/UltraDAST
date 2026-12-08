"""
Test target harness for OWASP Juice Shop.

This module provides a simplified interface for testing against OWASP Juice Shop.
For full integration, Docker deployment is recommended.
"""

import json
import requests
from pathlib import Path
from typing import Dict, Optional


class JuiceShopTarget:
    """Test harness for OWASP Juice Shop application."""
    
    def __init__(self, base_url: str = "http://localhost:3000"):
        """
        Initialize Juice Shop target.
        
        Args:
            base_url: Base URL of the Juice Shop instance
        """
        self.base_url = base_url
        self.ground_truth = None
    
    def is_running(self) -> bool:
        """
        Check if Juice Shop application is running.
        
        Returns:
            True if application is accessible, False otherwise
        """
        try:
            response = requests.get(f"{self.base_url}/", timeout=5)
            return response.status_code == 200
        except:
            return False
    
    def get_ground_truth(self) -> dict:
        """
        Load ground truth from JSON file.
        
        Returns:
            Ground truth dictionary
        """
        if self.ground_truth is None:
            ground_truth_path = Path(__file__).parent.parent / "ground_truth" / "juice_shop.json"
            with open(ground_truth_path, 'r') as f:
                self.ground_truth = json.load(f)
        return self.ground_truth
    
    def get_vulnerability_urls(self) -> list:
        """
        Get list of URLs from ground truth for testing.
        
        Returns:
            List of vulnerability URLs
        """
        ground_truth = self.get_ground_truth()
        urls = []
        for vuln in ground_truth.get('vulnerabilities', []):
            url = vuln.get('url', '')
            if url and url not in urls:
                urls.append(url)
        return urls
    
    def get_vulnerability_by_id(self, vuln_id: str) -> Optional[dict]:
        """
        Get specific vulnerability by ID.
        
        Args:
            vuln_id: Vulnerability ID
            
        Returns:
            Vulnerability dictionary or None
        """
        ground_truth = self.get_ground_truth()
        for vuln in ground_truth.get('vulnerabilities', []):
            if vuln.get('id') == vuln_id:
                return vuln
        return None
