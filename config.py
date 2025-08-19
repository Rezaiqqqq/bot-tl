"""
Configuration module for Telegram Virus Scanner Bot
"""

import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

class Config:
    """Bot configuration class"""
    
    # Telegram Bot Configuration
    TELEGRAM_BOT_TOKEN = os.getenv('TELEGRAM_BOT_TOKEN')
    
    # VirusTotal API Configuration
    VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY')
    VIRUSTOTAL_BASE_URL = "https://www.virustotal.com/vtapi/v2"
    
    # Metadefender API Configuration (Optional)
    METADEFENDER_API_KEY = os.getenv('METADEFENDER_API_KEY')
    
    # Cloudmersive API Configuration (Optional)
    CLOUDMERSIVE_API_KEY = os.getenv('CLOUDMERSIVE_API_KEY')
    
    # File size limits (in bytes)
    MAX_FILE_SIZE = 32 * 1024 * 1024  # 32MB
    
    # Scan timeouts (in seconds)
    SCAN_TIMEOUT = 30
    URL_SCAN_WAIT = 10
    FILE_SCAN_WAIT = 15
    
    @classmethod
    def validate(cls) -> bool:
        """Validate that all required configuration is present"""
        if not cls.TELEGRAM_BOT_TOKEN:
            raise ValueError("TELEGRAM_BOT_TOKEN is required")
        
        if not cls.VIRUSTOTAL_API_KEY:
            raise ValueError("VIRUSTOTAL_API_KEY is required")
        
        return True
