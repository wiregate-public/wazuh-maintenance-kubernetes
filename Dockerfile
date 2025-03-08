FROM python:3-alpine

RUN pip install requests

COPY src/ /app/

CMD ["python", "/app/server.py"]
