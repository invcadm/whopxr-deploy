FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt requirements-render.txt ./
RUN pip install --no-cache-dir -r requirements-render.txt && pip install --no-cache-dir --no-deps aiogram==2.25.2

COPY . .
RUN chmod +x /app/wp_checkout_linux /app/wp_checkout.exe 2>/dev/null || true

CMD ["python", "main.py"]
