"""
User rate limiting system for Telegram Virus Scanner Bot
"""

import json
import os
from datetime import datetime, timedelta
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

class UserLimitManager:
    """Manages daily usage limits for users"""
    
    def __init__(self, data_file: str = "user_usage.json"):
        self.data_file = data_file
        self.limits = {
            'urls_per_day': 10,
            'files_per_day': 1,
            'images_per_day': 2
        }
        self.usage_data = self.load_usage_data()
    
    def load_usage_data(self) -> Dict[str, Any]:
        """Load usage data from file"""
        if os.path.exists(self.data_file):
            try:
                with open(self.data_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"Error loading usage data: {e}")
        return {}
    
    def save_usage_data(self):
        """Save usage data to file"""
        try:
            with open(self.data_file, 'w', encoding='utf-8') as f:
                json.dump(self.usage_data, f, indent=2, ensure_ascii=False)
        except Exception as e:
            logger.error(f"Error saving usage data: {e}")
    
    def get_today_key(self) -> str:
        """Get today's date key"""
        return datetime.now().strftime("%Y-%m-%d")
    
    def clean_old_data(self):
        """Remove data older than 7 days"""
        cutoff_date = datetime.now() - timedelta(days=7)
        cutoff_key = cutoff_date.strftime("%Y-%m-%d")
        
        users_to_clean = []
        for user_id, user_data in self.usage_data.items():
            dates_to_remove = []
            for date_key in user_data.keys():
                if date_key < cutoff_key:
                    dates_to_remove.append(date_key)
            
            for date_key in dates_to_remove:
                del user_data[date_key]
            
            if not user_data:
                users_to_clean.append(user_id)
        
        for user_id in users_to_clean:
            del self.usage_data[user_id]
    
    def get_user_usage(self, user_id: int) -> Dict[str, int]:
        """Get today's usage for a user"""
        user_id_str = str(user_id)
        today = self.get_today_key()
        
        if user_id_str not in self.usage_data:
            self.usage_data[user_id_str] = {}
        
        if today not in self.usage_data[user_id_str]:
            self.usage_data[user_id_str][today] = {
                'urls': 0,
                'files': 0,
                'images': 0
            }
        
        return self.usage_data[user_id_str][today]
    
    def can_use_service(self, user_id: int, service_type: str) -> tuple[bool, str]:
        """Check if user can use a service type"""
        usage = self.get_user_usage(user_id)
        
        if service_type == 'url':
            if usage['urls'] >= self.limits['urls_per_day']:
                return False, f"تم تجاوز الحد اليومي للروابط ({self.limits['urls_per_day']}/يوم)"
        elif service_type == 'file':
            if usage['files'] >= self.limits['files_per_day']:
                return False, f"تم تجاوز الحد اليومي للملفات ({self.limits['files_per_day']}/يوم)"
        elif service_type == 'image':
            if usage['images'] >= self.limits['images_per_day']:
                return False, f"تم تجاوز الحد اليومي للصور ({self.limits['images_per_day']}/يوم)"
        
        return True, ""
    
    def increment_usage(self, user_id: int, service_type: str):
        """Increment usage counter for a user"""
        usage = self.get_user_usage(user_id)
        
        if service_type == 'url':
            usage['urls'] += 1
        elif service_type == 'file':
            usage['files'] += 1
        elif service_type == 'image':
            usage['images'] += 1
        
        self.save_usage_data()
    
    def get_usage_status(self, user_id: int) -> str:
        """Get formatted usage status for a user"""
        usage = self.get_user_usage(user_id)
        
        status = f"""
📊 **استخدامك اليوم:**

🔗 الروابط: {usage['urls']}/{self.limits['urls_per_day']}
📁 الملفات: {usage['files']}/{self.limits['files_per_day']}
📷 الصور: {usage['images']}/{self.limits['images_per_day']}

⏰ يتم إعادة تعيين الحدود يومياً في منتصف الليل
        """
        
        return status.strip()
    
    def reset_user_limits(self, user_id: int):
        """Reset limits for a specific user (admin function)"""
        user_id_str = str(user_id)
        today = self.get_today_key()
        
        if user_id_str in self.usage_data and today in self.usage_data[user_id_str]:
            self.usage_data[user_id_str][today] = {
                'urls': 0,
                'files': 0,
                'images': 0
            }
            self.save_usage_data()
    
    def is_admin(self, user_id: int) -> bool:
        """Check if user is admin (you can customize this)"""
        # Add your admin user IDs here
        admin_ids = []  # Add admin Telegram user IDs
        return user_id in admin_ids
