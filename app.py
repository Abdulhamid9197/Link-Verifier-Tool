import base64
import requests
from flask import Flask, render_template, request

app = Flask(__name__)

# ---------------------------------------------------------
# ضع مفتاح VirusTotal الخاص بك هنا بين علامتي التنصيص
API_KEY = "e3f32d0b656338dd5636f8d41c1ee6c5558b00f6e57ea6394036ae971b3f469e"
# ---------------------------------------------------------

def check_with_virustotal(url):
    """دالة تتصل بموقع VirusTotal لفحص الرابط"""
    try:
        # تجهيز الرابط ليتناسب مع متطلبات VirusTotal
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": API_KEY}

        # إرسال الطلب
        response = requests.get(api_url, headers=headers)
        
        if response.status_code == 200:
            data = response.json()
            stats = data['data']['attributes']['last_analysis_stats']
            
            # قراءة النتائج
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            
            if malicious > 0 or suspicious > 0:
                return "DANGER", f"⛔ تحذير: تم كشف هذا الرابط كموقع خبيث من قبل {malicious} محرك حماية!"
            else:
                return "SAFE", "✅ هذا الرابط نظيف وآمن (تم فحصه عالمياً)."
        elif response.status_code == 404:
            return "UNKNOWN", "⚠️ هذا الرابط جديد ولم يتم فحصه من قبل (توخ الحذر)."
        else:
            return "ERROR", "⚠️ لم نتمكن من فحص الرابط حالياً (تأكد من الرابط)."
            
    except Exception as e:
        return "ERROR", f"حدث خطأ في الاتصال: {str(e)}"

@app.route('/', methods=['GET', 'POST']) # أو @app.route('/verify_tool'...) حسب ملفك
def verify_tool():
    result = None
    status = None
    
    if request.method == 'POST':
        url_to_check = request.form.get('url_input', '').strip()
        
        # 1. القائمة البيضاء المحلية (سريعة)
        safe_domains = ['bisha.edu.sa', 'google.com', 'youtube.com']
        
        if not url_to_check:
            result = "الرجاء إدخال رابط."
            status = "warning"
            
        # 2. كشف رابط مشروعكم (المحاكاة) محلياً
        elif "/simulate/" in url_to_check and "onrender.com" in url_to_check:
            result = "🚫 تحذير: هذا الرابط تابع لمحاكاة تصيد (مشروع التخرج)!"
            status = "danger"
            
        # 3. إذا كان في القائمة البيضاء السريعة
        elif any(domain in url_to_check for domain in safe_domains):
            result = "✅ آمن: هذا موقع موثوق (قائمة بيضاء)."
            status = "success"
            
        # 4. الفحص العالمي عبر VirusTotal
        else:
            # هنا نستدعي الذكاء الحقيقي
            safety, message = check_with_virustotal(url_to_check)
            
            if safety == "DANGER":
                status = "danger"
                result = message
            elif safety == "SAFE":
                status = "success"
                result = message
            else:
                status = "warning"
                result = message

    return render_template('verifier.html', result=result, status=status)

if __name__ == '__main__':
    app.run(debug=True, port=5050)