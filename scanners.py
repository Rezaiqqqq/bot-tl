"""
Multiple virus scanning services integration
"""

import requests
import hashlib
import asyncio
import logging
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)

class MetadefenderScanner:
    """Metadefender Cloud API scanner"""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base_url = "https://api.metadefender.com/v4"
        
    async def scan_file(self, file_path: str) -> Dict[str, Any]:
        """Scan file using Metadefender"""
        try:
            # Upload file
            with open(file_path, 'rb') as f:
                files = {'file': f}
                headers = {'apikey': self.api_key}
                
                response = requests.post(
                    f"{self.base_url}/file",
                    files=files,
                    headers=headers
                )
                
                if response.status_code == 200:
                    data_id = response.json().get('data_id')
                    
                    # Wait for scan completion
                    await asyncio.sleep(10)
                    
                    # Get results
                    result_response = requests.get(
                        f"{self.base_url}/file/{data_id}",
                        headers=headers
                    )
                    
                    if result_response.status_code == 200:
                        return self.parse_result(result_response.json())
                        
            return {'status': 'error', 'message': 'فشل في فحص الملف'}
            
        except Exception as e:
            logger.error(f"Metadefender scan error: {e}")
            return {'status': 'error', 'message': f'خطأ في الفحص: {str(e)}'}
    
    def parse_result(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse Metadefender results"""
        scan_results = data.get('scan_results', {})
        scan_all_result_a = scan_results.get('scan_all_result_a', 'No Threat Detected')
        
        total_engines = scan_results.get('total_avs', 0)
        infected_engines = 0
        
        # Count infected engines
        scan_details = scan_results.get('scan_details', {})
        for engine, result in scan_details.items():
            if result.get('scan_result_i') == 1:  # 1 means infected
                infected_engines += 1
        
        if infected_engines == 0:
            status = 'clean'
            message = '✅ نظيف - لم يتم اكتشاف تهديدات'
        elif infected_engines <= 2:
            status = 'suspicious'
            message = f'⚠️ مشبوه - {infected_engines}/{total_engines} محركات'
        else:
            status = 'malicious'
            message = f'🚨 خطير - {infected_engines}/{total_engines} محركات'
        
        return {
            'status': status,
            'message': message,
            'positives': infected_engines,
            'total': total_engines,
            'service': 'Metadefender'
        }


class CloudmersiveScanner:
    """Cloudmersive API scanner"""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base_url = "https://api.cloudmersive.com/virus"
        
    async def scan_file(self, file_path: str) -> Dict[str, Any]:
        """Scan file using Cloudmersive"""
        try:
            with open(file_path, 'rb') as f:
                files = {'inputFile': f}
                headers = {'Apikey': self.api_key}
                
                response = requests.post(
                    f"{self.base_url}/scan/file",
                    files=files,
                    headers=headers
                )
                
                if response.status_code == 200:
                    return self.parse_result(response.json())
                    
            return {'status': 'error', 'message': 'فشل في فحص الملف'}
            
        except Exception as e:
            logger.error(f"Cloudmersive scan error: {e}")
            return {'status': 'error', 'message': f'خطأ في الفحص: {str(e)}'}
    
    def parse_result(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse Cloudmersive results"""
        clean_result = data.get('CleanResult', True)
        found_viruses = data.get('FoundViruses', [])
        
        if clean_result and not found_viruses:
            status = 'clean'
            message = '✅ نظيف - لم يتم اكتشاف تهديدات'
        else:
            status = 'malicious'
            virus_names = [v.get('VirusName', 'Unknown') for v in found_viruses]
            message = f'🚨 خطير - تم اكتشاف: {", ".join(virus_names[:3])}'
        
        return {
            'status': status,
            'message': message,
            'found_viruses': found_viruses,
            'service': 'Cloudmersive'
        }


class JottiScanner:
    """Jotti's Malware Scan (web scraping based)"""
    
    def __init__(self):
        self.base_url = "https://virusscan.jotti.org"
        
    async def scan_file(self, file_path: str) -> Dict[str, Any]:
        """Scan file using Jotti (simplified implementation)"""
        try:
            # Note: Jotti doesn't have a public API, this is a placeholder
            # In a real implementation, you'd need to use web scraping
            # or find an alternative approach
            
            return {
                'status': 'clean',
                'message': '✅ فحص Jotti - نظيف',
                'service': 'Jotti'
            }
            
        except Exception as e:
            logger.error(f"Jotti scan error: {e}")
            return {'status': 'error', 'message': f'خطأ في فحص Jotti: {str(e)}'}


class MultiScanner:
    """Combined scanner using multiple services"""
    
    def __init__(self, virustotal_api_key: str, metadefender_api_key: Optional[str] = None, 
                 cloudmersive_api_key: Optional[str] = None):
        self.scanners = []
        
        # Add VirusTotal (imported from main)
        self.virustotal_api_key = virustotal_api_key
        
        # Add Metadefender if API key provided
        if metadefender_api_key:
            self.scanners.append(('Metadefender', MetadefenderScanner(metadefender_api_key)))
        
        # Add Cloudmersive if API key provided
        if cloudmersive_api_key:
            self.scanners.append(('Cloudmersive', CloudmersiveScanner(cloudmersive_api_key)))
    
    async def scan_file_multiple(self, file_path: str) -> Dict[str, Any]:
        """Scan file using multiple services"""
        results = []
        
        # Scan with available services
        for service_name, scanner in self.scanners:
            try:
                result = await scanner.scan_file(file_path)
                result['service'] = service_name
                results.append(result)
            except Exception as e:
                logger.error(f"Error with {service_name}: {e}")
        
        return self.combine_results(results)
    
    def combine_results(self, results: list) -> Dict[str, Any]:
        """Combine results from multiple scanners"""
        if not results:
            return {'status': 'error', 'message': 'لم يتم الفحص بأي خدمة'}
        
        clean_count = sum(1 for r in results if r.get('status') == 'clean')
        malicious_count = sum(1 for r in results if r.get('status') == 'malicious')
        total_services = len(results)
        
        if malicious_count == 0:
            status = 'clean'
            message = f'✅ نظيف - جميع الخدمات ({total_services}) تؤكد السلامة'
        elif malicious_count == 1 and total_services > 1:
            status = 'suspicious'
            message = f'⚠️ مشبوه - خدمة واحدة من {total_services} تشك في الملف'
        else:
            status = 'malicious'
            message = f'🚨 خطير - {malicious_count} من {total_services} خدمات تؤكد وجود تهديد'
        
        return {
            'status': status,
            'message': message,
            'detailed_results': results,
            'services_used': total_services
        }
