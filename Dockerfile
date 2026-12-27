FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
ENV FASTMCP_HOST=0.0.0.0
ENV FASTMCP_PORT=8080
EXPOSE 8080
CMD ["python", "src/vata_mcp_siu/server.py"]
