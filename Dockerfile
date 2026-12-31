FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt mcp uvicorn pydantic cryptography
COPY s2s_ref.py s2s_mcp.py s2s_ledger.py ./
EXPOSE 8080
CMD ["python3", "s2s_mcp.py", "--http", "--host", "0.0.0.0", "--port", "8080"]
