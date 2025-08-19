# Telegram Virus Scanner Bot

بوت تلكرام لفحص الصور والملفات والروابط للتأكد من خلوها من الفيروسات والبرمجيات الخبيثة.

## الميزات

- 🔍 فحص الملفات والصور
- 🌐 فحص الروابط والمواقع
- 🛡️ استخدام VirusTotal API للفحص الشامل
- 📊 تقارير مفصلة عن نتائج الفحص
- 🇦🇷 واجهة باللغة العربية

## المتطلبات

- Python 3.8+
- Telegram Bot Token
- VirusTotal API Key

## التثبيت

1. **استنساخ المشروع:**
```bash
git clone <repository-url>
cd telegram-virus-scanner
```

2. **تثبيت المتطلبات:**
```bash
pip install -r requirements.txt
```

3. **إعداد المتغيرات البيئية:**
```bash
cp .env.example .env
```

4. **تحرير ملف `.env` وإضافة:**
```
TELEGRAM_BOT_TOKEN=your_bot_token_here
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
```

## الحصول على المفاتيح

### Telegram Bot Token
1. ابحث عن `@BotFather` في تلكرام
2. أرسل `/newbot`
3. اتبع التعليمات لإنشاء البوت
4. احفظ الـ Token المُعطى

### VirusTotal API Key
1. سجل في [VirusTotal](https://www.virustotal.com/)
2. اذهب إلى [API Key](https://www.virustotal.com/gui/my-apikey)
3. انسخ مفتاح الـ API

## تشغيل البوت

```bash
python main.py
```

## الاستخدام

### الأوامر المتاحة:
- `/start` - بدء البوت
- `/help` - عرض المساعدة
- `/scan [URL]` - فحص رابط محدد

### طرق الفحص:
1. **الملفات:** أرسل أي ملف للبوت مباشرة
2. **الصور:** أرسل صورة للبوت
3. **الروابط:** أرسل رابط أو استخدم الأمر `/scan`

## الحدود والقيود

- حجم الملف الأقصى: 32 ميجابايت
- معدل الطلبات: حسب حدود VirusTotal API
- أنواع الملفات المدعومة: جميع الأنواع

## الأمان

- لا يتم حفظ الملفات على الخادم
- جميع الملفات المؤقتة يتم حذفها بعد الفحص
- استخدام HTTPS لجميع الاتصالات

## المساهمة

مرحب بالمساهمات! يرجى فتح issue أو pull request.

## الترخيص

MIT License
