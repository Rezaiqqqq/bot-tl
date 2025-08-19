#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Telegram Virus Scanner Bot
A bot that scans images, files, and URLs for viruses and malware
"""

import os
import sys
import logging
import asyncio
import hashlib
import requests
import tempfile
from typing import Optional, Dict, Any
from urllib.parse import urlparse

# Set UTF-8 encoding for Windows console
if sys.platform.startswith('win'):
    import codecs
    sys.stdout = codecs.getwriter('utf-8')(sys.stdout.buffer, 'strict')
    sys.stderr = codecs.getwriter('utf-8')(sys.stderr.buffer, 'strict')

from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import (
    Application, 
    CommandHandler, 
    MessageHandler, 
    CallbackQueryHandler,
    ContextTypes,
    filters
)
from telegram.constants import ParseMode

from config import Config
from scanners import MultiScanner
from user_limits import UserLimitManager

# Configure logging
logging.basicConfig(
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    level=logging.INFO
)
logger = logging.getLogger(__name__)

class VirusScannerBot:
    def __init__(self, bot_token: str, virustotal_api_key: str):
        self.bot_token = bot_token
        self.virustotal_api_key = virustotal_api_key
        self.virustotal_base_url = Config.VIRUSTOTAL_BASE_URL
        
        # Initialize multi-scanner
        self.multi_scanner = MultiScanner(
            virustotal_api_key=virustotal_api_key,
            metadefender_api_key=Config.METADEFENDER_API_KEY,
            cloudmersive_api_key=Config.CLOUDMERSIVE_API_KEY
        )
        
        # Initialize user limit manager
        self.limit_manager = UserLimitManager()
        
    async def start_command(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle /start command"""
        welcome_text = """
🛡️ **مرحباً بك في بوت فحص الفيروسات**

يمكنني فحص:
• 📷 الصور
• 📁 الملفات
• 🔗 الروابط

**الأوامر المتاحة:**
/start - بدء البوت
/help - المساعدة
/scan - فحص رابط
/usage - عرض استخدامك اليومي

**حدود الاستخدام اليومية:**
🔗 10 روابط
📁 1 ملف
📷 2 صور

**كيفية الاستخدام:**
1. أرسل لي صورة أو ملف
2. أرسل لي رابط للفحص
3. استخدم /usage لمعرفة استخدامك

سأقوم بفحص المحتوى باستخدام خدمات متعددة للتأكد من سلامته.
        """
        
        keyboard = [
            [InlineKeyboardButton("📖 المساعدة", callback_data="help")],
            [InlineKeyboardButton("🔍 بدء الفحص", callback_data="scan")]
        ]
        reply_markup = InlineKeyboardMarkup(keyboard)
        
        await update.message.reply_text(
            welcome_text,
            parse_mode=ParseMode.MARKDOWN,
            reply_markup=reply_markup
        )

    async def help_command(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle /help command"""
        help_text = """
🔍 **دليل استخدام بوت فحص الفيروسات**

**الميزات:**
• فحص الصور والملفات للتأكد من خلوها من الفيروسات
• فحص الروابط للتأكد من أمانها
• استخدام VirusTotal API للفحص الشامل

**طرق الفحص:**
1. **الملفات والصور:** أرسل الملف مباشرة للبوت
2. **الروابط:** أرسل الرابط أو استخدم `/scan [URL]`

**معلومات الأمان:**
• جميع الملفات يتم فحصها باستخدام خدمة VirusTotal
• لا يتم حفظ الملفات على الخادم
• النتائج تعتمد على قواعد بيانات مكافحة الفيروسات المحدثة

**ملاحظة:** قد يستغرق الفحص بعض الوقت حسب حجم الملف.
        """
        
        await update.message.reply_text(help_text, parse_mode=ParseMode.MARKDOWN)

    async def scan_url_command(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle /scan command with URL"""
        if not context.args:
            await update.message.reply_text(
                "❌ يرجى إدخال رابط للفحص\n\nمثال: `/scan https://example.com`",
                parse_mode=ParseMode.MARKDOWN
            )
            return
        
        url = context.args[0]
        await self.scan_url(update, url)

    async def usage_command(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle /usage command"""
        user_id = update.effective_user.id
        usage_status = self.limit_manager.get_usage_status(user_id)
        await update.message.reply_text(usage_status, parse_mode=ParseMode.MARKDOWN)

    async def handle_document(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle file uploads"""
        user_id = update.effective_user.id
        document = update.message.document
        logger.info(f"Received document: {document.file_name}, size: {document.file_size}")
        
        # Check user limits
        can_use, limit_msg = self.limit_manager.can_use_service(user_id, 'file')
        if not can_use:
            await update.message.reply_text(f"❌ {limit_msg}")
            return
        
        # Check file size (VirusTotal has limits)
        if document.file_size > Config.MAX_FILE_SIZE:
            await update.message.reply_text(
                "❌ حجم الملف كبير جداً. الحد الأقصى 32 ميجابايت."
            )
            return
        
        await update.message.reply_text("🔍 جاري تحميل وفحص الملف...")
        
        try:
            # Download file
            file = await context.bot.get_file(document.file_id)
            
            with tempfile.NamedTemporaryFile(delete=False) as temp_file:
                temp_file_path = temp_file.name
                
            # Download after closing the file handle
            await file.download_to_drive(temp_file_path)
            
            try:
                # Scan file with multiple services
                result = await self.scan_file_enhanced(temp_file_path, document.file_name)
                await self.send_scan_result(update, result, document.file_name)
                
                # Increment usage counter
                self.limit_manager.increment_usage(user_id, 'file')
            finally:
                # Clean up - ensure file is closed before deletion
                try:
                    os.unlink(temp_file_path)
                except OSError:
                    pass  # File might already be deleted
                
        except Exception as e:
            logger.error(f"Error processing document: {e}")
            await update.message.reply_text(
                "❌ حدث خطأ أثناء فحص الملف. يرجى المحاولة مرة أخرى."
            )

    async def handle_photo(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle photo uploads"""
        user_id = update.effective_user.id
        photo = update.message.photo[-1]  # Get highest resolution
        logger.info(f"Received photo: {photo.file_id}, size: {photo.file_size}")
        
        # Check user limits
        can_use, limit_msg = self.limit_manager.can_use_service(user_id, 'image')
        if not can_use:
            await update.message.reply_text(f"❌ {limit_msg}")
            return
        
        await update.message.reply_text("🔍 جاري تحميل وفحص الصورة...")
        
        try:
            # Download photo
            file = await context.bot.get_file(photo.file_id)
            
            with tempfile.NamedTemporaryFile(delete=False, suffix='.jpg') as temp_file:
                temp_file_path = temp_file.name
                
            # Download after closing the file handle
            await file.download_to_drive(temp_file_path)
            
            try:
                # Scan photo with multiple services
                result = await self.scan_file_enhanced(temp_file_path, "image.jpg")
                await self.send_scan_result(update, result, "الصورة")
                
                # Increment usage counter
                self.limit_manager.increment_usage(user_id, 'image')
            finally:
                # Clean up - ensure file is closed before deletion
                try:
                    os.unlink(temp_file_path)
                except OSError:
                    pass  # File might already be deleted
                
        except Exception as e:
            logger.error(f"Error processing photo: {e}")
            await update.message.reply_text(
                "❌ حدث خطأ أثناء فحص الصورة. يرجى المحاولة مرة أخرى."
            )

    async def handle_text_url(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle URLs sent as text messages"""
        text = update.message.text
        
        # Simple URL detection
        if text.startswith(('http://', 'https://', 'www.')):
            if text.startswith('www.'):
                text = 'https://' + text
            await self.scan_url(update, text)
        else:
            await update.message.reply_text(
                "📝 أرسل لي:\n• ملف أو صورة للفحص\n• رابط للفحص\n• استخدم /help للمساعدة"
            )

    async def scan_file_enhanced(self, file_path: str, filename: str) -> Dict[str, Any]:
        """Enhanced file scanning with multiple services"""
        try:
            # Try multi-scanner first if additional APIs are available
            if hasattr(self.multi_scanner, 'scanners') and self.multi_scanner.scanners:
                multi_result = await self.multi_scanner.scan_file_multiple(file_path)
                if multi_result.get('status') != 'error':
                    return multi_result
            
            # Fallback to VirusTotal
            return await self.scan_file(file_path, filename)
            
        except Exception as e:
            logger.error(f"Enhanced scan error: {e}")
            return await self.scan_file(file_path, filename)

    async def scan_file(self, file_path: str, filename: str) -> Dict[str, Any]:
        """Scan file using VirusTotal API"""
        try:
            # Calculate file hash
            with open(file_path, 'rb') as f:
                file_hash = hashlib.sha256(f.read()).hexdigest()
            
            # First, check if file hash exists in VirusTotal
            hash_result = await self.check_file_hash(file_hash)
            if hash_result:
                return hash_result
            
            # If not found, upload file for scanning
            return await self.upload_file_for_scan(file_path, filename)
            
        except Exception as e:
            logger.error(f"Error scanning file: {e}")
            return {
                'status': 'error',
                'message': f'خطأ في فحص الملف: {str(e)}'
            }

    async def check_file_hash(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """Check if file hash exists in VirusTotal database"""
        try:
            url = f"{self.virustotal_base_url}/file/report"
            params = {
                'apikey': self.virustotal_api_key,
                'resource': file_hash
            }
            
            response = requests.get(url, params=params)
            data = response.json()
            
            if data.get('response_code') == 1:
                return self.parse_virustotal_result(data)
            
            return None
            
        except Exception as e:
            logger.error(f"Error checking file hash: {e}")
            return None

    async def upload_file_for_scan(self, file_path: str, filename: str) -> Dict[str, Any]:
        """Upload file to VirusTotal for scanning"""
        try:
            url = f"{self.virustotal_base_url}/file/scan"
            
            with open(file_path, 'rb') as f:
                files = {'file': (filename, f)}
                data = {'apikey': self.virustotal_api_key}
                
                response = requests.post(url, files=files, data=data)
                result = response.json()
                
                if result.get('response_code') == 1:
                    # Wait a bit and then get the report
                    await asyncio.sleep(Config.FILE_SCAN_WAIT)  # Wait for scan to complete
                    return await self.get_scan_report(result.get('resource'))
                
                return {
                    'status': 'error',
                    'message': 'فشل في رفع الملف للفحص'
                }
                
        except Exception as e:
            logger.error(f"Error uploading file: {e}")
            return {
                'status': 'error',
                'message': f'خطأ في رفع الملف: {str(e)}'
            }

    async def get_scan_report(self, resource: str) -> Dict[str, Any]:
        """Get scan report from VirusTotal"""
        try:
            url = f"{self.virustotal_base_url}/file/report"
            params = {
                'apikey': self.virustotal_api_key,
                'resource': resource
            }
            
            response = requests.get(url, params=params)
            data = response.json()
            
            return self.parse_virustotal_result(data)
            
        except Exception as e:
            logger.error(f"Error getting scan report: {e}")
            return {
                'status': 'error',
                'message': f'خطأ في الحصول على تقرير الفحص: {str(e)}'
            }

    async def scan_url(self, update: Update, url: str) -> None:
        """Scan URL using VirusTotal API"""
        user_id = update.effective_user.id
        
        # Check user limits
        can_use, limit_msg = self.limit_manager.can_use_service(user_id, 'url')
        if not can_use:
            await update.message.reply_text(f"❌ {limit_msg}")
            return
        
        await update.message.reply_text("🔍 جاري فحص الرابط...")
        
        try:
            # Submit URL for scanning
            scan_url = f"{self.virustotal_base_url}/url/scan"
            data = {
                'apikey': self.virustotal_api_key,
                'url': url
            }
            
            response = requests.post(scan_url, data=data)
            result = response.json()
            
            if result.get('response_code') == 1:
                # Wait and get report
                await asyncio.sleep(Config.URL_SCAN_WAIT)
                report_result = await self.get_url_report(url)
                await self.send_scan_result(update, report_result, url)
                
                # Increment usage counter
                self.limit_manager.increment_usage(user_id, 'url')
            else:
                await update.message.reply_text("❌ فشل في فحص الرابط")
                
        except Exception as e:
            logger.error(f"Error scanning URL: {e}")
            await update.message.reply_text(
                "❌ حدث خطأ أثناء فحص الرابط. يرجى المحاولة مرة أخرى."
            )

    async def get_url_report(self, url: str) -> Dict[str, Any]:
        """Get URL scan report from VirusTotal"""
        try:
            report_url = f"{self.virustotal_base_url}/url/report"
            params = {
                'apikey': self.virustotal_api_key,
                'resource': url
            }
            
            response = requests.get(report_url, params=params)
            data = response.json()
            
            return self.parse_virustotal_result(data)
            
        except Exception as e:
            logger.error(f"Error getting URL report: {e}")
            return {
                'status': 'error',
                'message': f'خطأ في الحصول على تقرير الرابط: {str(e)}'
            }

    def parse_virustotal_result(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse VirusTotal API response"""
        if data.get('response_code') == 0:
            return {
                'status': 'not_found',
                'message': 'لم يتم العثور على نتائج في قاعدة البيانات'
            }
        
        if data.get('response_code') == -2:
            return {
                'status': 'queued',
                'message': 'الفحص في قائمة الانتظار، يرجى المحاولة لاحقاً'
            }
        
        positives = data.get('positives', 0)
        total = data.get('total', 0)
        scan_date = data.get('scan_date', 'غير محدد')
        
        if positives == 0:
            status = 'clean'
            message = '✅ نظيف - لم يتم اكتشاف أي تهديدات'
        elif positives <= 2:
            status = 'suspicious'
            message = f'⚠️ مشبوه - تم اكتشاف {positives} من {total} محركات الفحص'
        else:
            status = 'malicious'
            message = f'🚨 خطير - تم اكتشاف {positives} من {total} محركات الفحص'
        
        return {
            'status': status,
            'message': message,
            'positives': positives,
            'total': total,
            'scan_date': scan_date,
            'permalink': data.get('permalink', '')
        }

    async def send_scan_result(self, update: Update, result: Dict[str, Any], item_name: str) -> None:
        """Send scan result to user"""
        status = result.get('status')
        message = result.get('message')
        
        if status == 'clean':
            emoji = "✅"
            color = "🟢"
        elif status == 'suspicious':
            emoji = "⚠️"
            color = "🟡"
        elif status == 'malicious':
            emoji = "🚨"
            color = "🔴"
        else:
            emoji = "❓"
            color = "⚪"
        
        result_text = f"""
{emoji} **نتيجة الفحص**

**العنصر:** {item_name}
**الحالة:** {color} {message}
        """
        
        if 'positives' in result and 'total' in result:
            result_text += f"\n**التفاصيل:** {result['positives']}/{result['total']} محركات اكتشفت تهديدات"
        
        if 'scan_date' in result:
            result_text += f"\n**تاريخ الفحص:** {result['scan_date']}"
        
        keyboard = []
        if result.get('permalink'):
            keyboard.append([InlineKeyboardButton("📊 التقرير المفصل", url=result['permalink'])])
        
        keyboard.append([InlineKeyboardButton("🔍 فحص جديد", callback_data="scan")])
        
        reply_markup = InlineKeyboardMarkup(keyboard) if keyboard else None
        
        await update.message.reply_text(
            result_text,
            parse_mode=ParseMode.MARKDOWN,
            reply_markup=reply_markup
        )

    async def button_callback(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        """Handle inline keyboard button presses"""
        query = update.callback_query
        await query.answer()
        
        if query.data == "help":
            await self.help_command(update, context)
        elif query.data == "scan":
            await query.edit_message_text(
                "🔍 **بدء الفحص**\n\nأرسل لي:\n• ملف أو صورة\n• رابط للفحص\n• استخدم /scan [URL]",
                parse_mode=ParseMode.MARKDOWN
            )

    def run(self):
        """Start the bot"""
        # Create application
        application = Application.builder().token(self.bot_token).build()
        
        # Add handlers
        application.add_handler(CommandHandler("start", self.start_command))
        application.add_handler(CommandHandler("help", self.help_command))
        application.add_handler(CommandHandler("scan", self.scan_url_command))
        application.add_handler(CommandHandler("usage", self.usage_command))
        application.add_handler(MessageHandler(filters.Document.ALL, self.handle_document))
        application.add_handler(MessageHandler(filters.PHOTO, self.handle_photo))
        application.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, self.handle_text_url))
        application.add_handler(CallbackQueryHandler(self.button_callback))
        
        # Start bot
        logger.info("Starting Telegram Virus Scanner Bot...")
        application.run_polling(allowed_updates=Update.ALL_TYPES)


def main():
    """Main function"""
    try:
        # Validate configuration
        Config.validate()
        
        # Create and run bot
        bot = VirusScannerBot(Config.TELEGRAM_BOT_TOKEN, Config.VIRUSTOTAL_API_KEY)
        bot.run()
        
    except ValueError as e:
        logger.error(f"Configuration error: {e}")
        print(f"Configuration error: {e}")
        print("Please ensure .env file exists with required API keys")
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        print(f"Unexpected error: {e}")


if __name__ == '__main__':
    main()
