# استخدام صورة بايثون الرسمية
FROM python:3.10-slim

# تثبيت متطلبات النظام الأساسية (مثل أدوات معالجة الصور إذا لزم الأمر لـ CamGuard)
RUN apt-get update && apt-get install -y \
    build-essential \
    libgl1 \
    libglib2.0-0 \
    util-linux \
    && rm -rf /var/lib/apt/lists/*

# تحديد مجلد العمل داخل الحاوية
WORKDIR /app


# نسخ ملف المتطلبات من داخل مجلد backend وتثبيتها
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# نسخ باقي ملفات المشروع ثم التشغيل بمستخدم غير جذري
COPY . .
COPY docker-entrypoint.sh /docker-entrypoint.sh
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin sentinel \
    && mkdir -p /app/logs /app/uploads /app/data \
    && chown -R sentinel:sentinel /app \
    && chmod 755 /docker-entrypoint.sh

ENV FLASK_ENV=prod
EXPOSE 8000

# The entrypoint prepares writable directories, then drops to the sentinel user.
ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "--timeout", "60", "backend.wsgi:app"]