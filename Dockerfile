FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir flask gunicorn gevent
COPY . .
EXPOSE 5000
CMD ["sh", "-c", "python3 -c 'import app; app.init_db()' && gunicorn -k gevent -w 1 --worker-connections 2000 -b 0.0.0.0:5000 app:app"]
