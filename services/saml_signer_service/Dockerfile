FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

EXPOSE 8100

# Mount or inject your signing certificate/key at /certs (see README).
ENV SIGNING_PRIVATE_KEY_PATH=/certs/signing-key.pem
ENV SIGNING_PUBLIC_CERT_PATH=/certs/signing-cert.pem

CMD ["gunicorn", "--bind", "0.0.0.0:8100", "--workers", "2", "app:app"]
